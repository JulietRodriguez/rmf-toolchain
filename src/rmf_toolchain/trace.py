"""Link each not-satisfied assessment finding to the POA&M item that addresses it.

The assessment (fedramp-control-validator, boundary-drift-detector) and the
POA&Ms (poam-generator from the ISSO's list, stig-poam-builder from STIG
checklists and ACAS) are built separately, so nothing in their output says
which POA&M item covers which finding. This module makes those links explicit,
in OSCAL, and records how each one was made.

Joins, tried in this order for each not-satisfied finding:

1. **ISSO entry, on control.** An entry in the ISSO's POA&M list (poam-generator)
   names one control. It links to the finding for that control if exactly one
   not-satisfied finding has it. If the entry's text names the finding's
   resource, the link is recorded as "control and resource"; if not, as
   "control only". Two or more findings for the control and no resource named
   means no link: a person has to say which.
2. **STIG or ACAS item, on control and resource.** A stig-poam-builder item links
   to a finding when one of the item's controls (mapped from DISA CCIs) is the
   finding's control and one of the item's hosts is the finding's resource.
   Hosts are matched to AWS resource IDs through the instances' Name tags in the
   AWS Config inventory. stig-poam-builder maps every ACAS finding to one default
   control (SI-2), so an ACAS item only links if it lists a CVE: a known flaw
   with a vendor fix, which is what a missing-patch finding is about. Weak
   ciphers or a version banner aren't missing patches, even on the same host.
3. **Same evidence.** Two findings that rest on the same evidence (the same
   observation title, such as one AWS Config rule, on the same resource) are one
   weakness filed under two controls. If one of them is linked, the other links
   to the same POA&M item.
4. **No POA&M item.** Findings none of the above links get a new POA&M item,
   one per weakness (findings with the same evidence share one), holding only
   what the assessment knows. Owner, milestones, due date and
   severity stay empty for a person to fill in, so the readiness check flags it.

A link copies the finding and its observations into the POA&M (same UUIDs) and
adds them to the item's related-findings and related-observations. Every link
is written into the POA&M's metadata remarks and the item's remarks.
"""

from __future__ import annotations

import copy
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

from rmf_toolchain.stitch import NS, _note

_UUID_NS = uuid.UUID("9a1c3f52-2a8e-5b8e-8f4b-3d6a0c1e7b21")


def control_from_target(target_id: str) -> str:
    """'ac-2_obj' -> 'AC-2'; 'ac-17.2_smt' -> 'AC-17(2)'; 'IA-5(1)' -> 'IA-5(1)'."""
    t = re.sub(r"_(obj|smt)(\..*)?$", "", (target_id or "").strip().lower())
    m = re.fullmatch(r"([a-z]{2})-(\d+)(?:[.(](\d+)\)?)?", t)
    if not m:
        return (target_id or "").upper()
    fam, num, enh = m.groups()
    return f"{fam.upper()}-{int(num)}" + (f"({int(enh)})" if enh else "")


def _short(resource: str) -> str:
    """ARN or ID -> the short resource ID ('arn:aws:s3:::b' -> 'b', '.../instance/i-1' -> 'i-1')."""
    return re.split(r"[:/]", resource)[-1] if resource else resource


def _props(obj: dict, name: str) -> list[str]:
    return [str(p.get("value", "")) for p in obj.get("props", []) or [] if p.get("name") == name]


@dataclass
class Weakness:
    """One not-satisfied finding in an Assessment Results document."""

    source: str
    finding: dict
    observations: list[dict]
    control: str
    resources: set[str]
    evidence: set[tuple[str, str]]

    @property
    def label(self) -> str:
        return f"{self.control} ({self.finding.get('title', self.finding['uuid'])})"


@dataclass
class Item:
    """One POA&M item a finding can link to."""

    poam: str  # "isso" or "stig"
    uuid: str
    title: str
    controls: list[str]
    resources: set[str]
    text: str = ""
    hosts: dict[str, str] = field(default_factory=dict)  # host -> resource it matched
    acas: bool = False
    cves: list[str] = field(default_factory=list)


@dataclass
class Link:
    weakness: Weakness
    item: Item
    how: str


@dataclass
class Plan:
    links: list[Link]
    unplanned: list[Weakness]
    notes: list[str]


def weaknesses(ar: dict, source: str) -> list[Weakness]:
    out = []
    for res in ar["assessment-results"].get("results", []):
        inv = {
            i["uuid"]: (_props(i, "asset-id") or [""])[0]
            for i in res.get("local-definitions", {}).get("inventory-items", [])
        }
        obs = {o["uuid"]: o for o in res.get("observations", [])}
        for f in res.get("findings", []):
            if f.get("target", {}).get("status", {}).get("state") != "not-satisfied":
                continue
            linked = [
                obs[r["observation-uuid"]] for r in f.get("related-observations", []) if r["observation-uuid"] in obs
            ]
            resources: set[str] = set()
            evidence: set[tuple[str, str]] = set()
            for o in linked:
                for s in o.get("subjects", []):
                    r = s.get("title") or _short(inv.get(s.get("subject-uuid", ""), ""))
                    if r:
                        resources.add(r)
                        evidence.add((o.get("title", ""), r))
            control = control_from_target(f["target"]["target-id"])
            out.append(Weakness(source, f, linked, control, resources, evidence))
    return out


def host_aliases(inventory: dict) -> dict[str, str]:
    """Name tag -> resource ID, from an AWS Config inventory (select-resource-config results)."""
    import json

    aliases = {}
    for raw in inventory.get("Results", []):
        rec = json.loads(raw) if isinstance(raw, str) else raw
        name, rid = rec.get("resourceName"), rec.get("resourceId")
        tags = rec.get("tags") or {}
        name = name or (tags.get("Name") if isinstance(tags, dict) else None)
        if name and rid:
            aliases[name.lower()] = rid
    return aliases


def isso_items(poam: dict) -> list[Item]:
    root = poam["plan-of-action-and-milestones"]
    return [
        Item(
            "isso",
            i["uuid"],
            i.get("title", ""),
            _props(i, "security-control"),
            set(),
            text=f"{i.get('title', '')} {i.get('description', '')}",
        )
        for i in root.get("poam-items", [])
    ]


def stig_items(poam: dict, aliases: dict[str, str]) -> list[Item]:
    root = poam["plan-of-action-and-milestones"]
    inv = {
        i["uuid"]: (_props(i, "asset-id") or [""])[0]
        for i in root.get("local-definitions", {}).get("inventory-items", [])
    }
    obs = {o["uuid"]: o for o in root.get("observations", [])}
    risks = {r["uuid"]: r for r in root.get("risks", [])}
    items = []
    for i in root.get("poam-items", []):
        controls = _props(i, "control") + _props(i, "related-control")
        linked_risks = [risks[r["risk-uuid"]] for r in i.get("related-risks", []) if r["risk-uuid"] in risks]
        acas = any(src.startswith("ACAS") for r in linked_risks for src in _props(r, "source"))
        cves = [c for r in linked_risks for c in _props(r, "cve")]
        hosts: dict[str, str] = {}
        for ro in i.get("related-observations", []):
            for s in obs.get(ro["observation-uuid"], {}).get("subjects", []):
                host = inv.get(s.get("subject-uuid", ""), "")
                if host:
                    hosts[host] = aliases.get(host.lower(), host)
        items.append(
            Item(
                "stig", i["uuid"], i.get("title", ""), controls, set(hosts.values()), hosts=hosts, acas=acas, cves=cves
            )
        )
    return items


def _names_resource(text: str, resources: set[str]) -> bool:
    return any(re.search(rf"(?<![\w-]){re.escape(r)}(?![\w-])", text) for r in resources)


def plan_links(found: list[Weakness], isso: list[Item], stig: list[Item]) -> Plan:
    links: list[Link] = []
    notes: list[str] = []
    linked: dict[int, list[Item]] = {}

    def add(w: Weakness, item: Item, how: str) -> None:
        if any(x.uuid == item.uuid for x in linked.get(id(w), [])):
            return
        linked.setdefault(id(w), []).append(item)
        links.append(Link(w, item, how))

    for item in isso:
        for control in item.controls:
            cands = [w for w in found if w.control == control]
            named = [w for w in cands if _names_resource(item.text, w.resources)]
            if len(named) == 1:
                add(
                    named[0], item, f"control and resource ({control}; the entry names {sorted(named[0].resources)[0]})"
                )
            elif len(cands) == 1:
                add(cands[0], item, f"control only ({control}; the entry names no resource)")
            elif cands:
                notes.append(f"'{item.title}' ({control}) matches {len(cands)} findings and names none of their "
                             "resources, so it isn't linked; a person needs to say which.")  # fmt: skip

    for w in found:
        candidates = [i for i in stig if w.control in i.controls and w.resources & i.resources]
        skipped = [i for i in candidates if i.acas and not i.cves]
        matches = [i for i in candidates if i not in skipped]
        for item in skipped:
            notes.append(f"'{item.title}' matches {w.label} on control and resource, but it's an ACAS finding "
                         "with no CVE, so it isn't treated as a missing patch and isn't linked.")  # fmt: skip
        for item in matches:
            hosts = sorted(h for h, r in item.hosts.items() if r in w.resources)
            via = ", ".join(f"{h} is {item.hosts[h]}" for h in hosts)
            how = f"control and resource ({w.control}; {via})"
            if len(matches) > 1:
                how += f"; {len(matches)} items match, so a person should confirm which address it"
            add(w, item, how)
        if len(matches) > 1:
            notes.append(f"{w.label} [{w.source}] matches {len(matches)} STIG/ACAS items on control and resource. "
                         "All are linked; a person should confirm which address it.")  # fmt: skip

    changed = True
    while changed:
        changed = False
        for w in found:
            if id(w) in linked:
                continue
            for v in found:
                shared = w.evidence & v.evidence
                if v is w or id(v) not in linked or not shared:
                    continue
                title, resource = sorted(shared)[0]
                unsure = any("should confirm" in x.how for x in links if x.weakness is v)
                for item in list(linked[id(v)]):
                    how = f"same evidence as {v.control} ({title} on {resource})"
                    add(w, item, how + ("; inherits a match a person should confirm" if unsure else ""))
                changed = True
                break

    unplanned = [w for w in found if id(w) not in linked]
    return Plan(links, unplanned, notes)


def unplanned_groups(unplanned: list[Weakness]) -> list[list[Weakness]]:
    """Group unlinked findings that rest on the same evidence: one weakness, one item."""
    groups: list[list[Weakness]] = []
    for w in unplanned:
        home = next((g for g in groups if any(w.evidence & v.evidence for v in g)), None)
        if home is None:
            groups.append([w])
        else:
            home.append(w)
    return groups


def _ensure(root: dict, key: str, obj: dict, source: str) -> None:
    existing = {o["uuid"] for o in root.get(key, [])}
    if obj["uuid"] in existing:
        return
    copied = copy.deepcopy(obj)
    remark = f"Copied by rmf-toolchain from {source}, where this {key[:-1]} is defined."
    copied["remarks"] = f"{copied['remarks']}\n\n{remark}" if copied.get("remarks") else remark
    root.setdefault(key, []).append(copied)


def _attach(root: dict, item: dict, w: Weakness) -> None:
    _ensure(root, "findings", w.finding, w.source)
    for o in w.observations:
        _ensure(root, "observations", o, w.source)
    rf = item.setdefault("related-findings", [])
    if not any(r["finding-uuid"] == w.finding["uuid"] for r in rf):
        rf.append({"finding-uuid": w.finding["uuid"]})
    ro = item.setdefault("related-observations", [])
    for o in w.observations:
        if not any(r["observation-uuid"] == o["uuid"] for r in ro):
            ro.append({"observation-uuid": o["uuid"]})


def _item_note(item: dict, text: str) -> None:
    item["remarks"] = f"{item['remarks']}\n\n{text}" if item.get("remarks") else text


def apply_plan(poams: dict[str, dict], plan: Plan) -> dict[str, dict]:
    """Return copies of the POA&Ms (keyed "isso", "stig") with the plan's links written in."""
    out = {k: copy.deepcopy(v) for k, v in poams.items()}
    roots = {k: v["plan-of-action-and-milestones"] for k, v in out.items()}
    lines: dict[str, list[str]] = {k: [] for k in out}
    for link in plan.links:
        root = roots[link.item.poam]
        item = next(i for i in root["poam-items"] if i["uuid"] == link.item.uuid)
        _attach(root, item, link.weakness)
        _item_note(item, f"rmf-toolchain: addresses assessment finding {link.weakness.label} from "
                         f"{link.weakness.source}; linked on {link.how}.")  # fmt: skip
        lines[link.item.poam].append(
            f"'{link.item.title}' <- {link.weakness.label} [{link.weakness.source}]: {link.how}."
        )
    isso = roots["isso"]
    for group in unplanned_groups(plan.unplanned):
        controls = list(dict.fromkeys(w.control for w in group))
        labels = ", ".join(w.label for w in group)
        sources = ", ".join(dict.fromkeys(w.source for w in group))
        item = {
            "uuid": str(uuid.uuid5(_UUID_NS, group[0].finding["uuid"])),
            "title": f"{', '.join(controls)} not satisfied: no POA&M entry yet",
            "description": f"The assessment found {labels} not satisfied ({sources}), and no POA&M entry "
            "covers it. Owner, milestones, due date and severity need to be set by a person.",
            "props": [{"name": "security-control", "ns": NS, "value": c} for c in controls],
        }
        for w in group:
            _attach(isso, item, w)
        why = " They rest on the same evidence, so they're one item." if len(group) > 1 else ""
        _item_note(item, f"rmf-toolchain: added because no POA&M entry addresses these findings.{why}")
        isso["poam-items"].append(item)
        lines["isso"].append(f"Added one item for {labels} [{sources}]: no POA&M entry addresses it.{why}")
    for k, root in roots.items():
        if lines[k]:
            body = "\n".join(f"- {x}" for x in [*lines[k], *(f"Note: {n}" for n in plan.notes)])
            _note(root["metadata"], "rmf-toolchain: linked assessment findings to POA&M items. Each finding and "
                                    "its observations are copied here with their original UUIDs.\n" + body)  # fmt: skip
    return out


def summary(plan: Plan, found: list[Weakness]) -> dict[str, Any]:
    kinds = {"control only": 0, "control and resource": 0, "same evidence": 0}
    for link in plan.links:
        for k in kinds:
            if link.how.startswith(k):
                kinds[k] += 1
    confirm = sorted({link.weakness.label for link in plan.links if "should confirm" in link.how})
    covered = {id(link.weakness) for link in plan.links}
    return {
        "findings": len(found),
        "linked": sum(1 for w in found if id(w) in covered),
        "unplanned": len(plan.unplanned),
        "unplanned_items": len(unplanned_groups(plan.unplanned)),
        "links_by_join": kinds,
        "links": [
            {
                "finding": link.weakness.label,
                "source": link.weakness.source,
                "finding_uuid": link.weakness.finding["uuid"],
                "poam": link.item.poam,
                "poam_item": link.item.title,
                "poam_item_uuid": link.item.uuid,
                "join": link.how,
            }
            for link in plan.links
        ],
        "unplanned_findings": [w.label for w in plan.unplanned],
        "to_confirm": confirm,
        "notes": plan.notes,
    }
