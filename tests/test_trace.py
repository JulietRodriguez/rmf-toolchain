import copy
import json

import pytest

from rmf_toolchain import trace
from rmf_toolchain.stitch import NS

SG, VPC, APP = "sg-1", "vpc-1", "i-2"


def _obs(uuid, title, resource):
    return {"uuid": uuid, "title": title, "description": "d", "methods": ["TEST"], "collected": "2026-11-17T00:00:00Z",
            "subjects": [{"subject-uuid": f"s-{uuid}", "type": "component", "title": resource}]}  # fmt: skip


def _finding(uuid, target, obs_uuid, state="not-satisfied"):
    return {"uuid": uuid, "title": f"{target} title", "description": "d",
            "target": {"type": "objective-id", "target-id": target, "status": {"state": state}},
            "related-observations": [{"observation-uuid": obs_uuid}]}  # fmt: skip


AR = {
    "assessment-results": {
        "results": [
            {
                "observations": [
                    _obs("o1", "AWS Config: restricted-ssh", SG),
                    _obs("o2", "AWS Config: restricted-ssh", SG),
                    _obs("o3", "AWS Config: vpc-flow-logs-enabled", VPC),
                    _obs("o4", "AWS Config: patch-compliance", APP),
                    _obs("o5", "AWS Config: patch-compliance", APP),
                    _obs("o6", "AWS Config: lonely-rule", "acct"),
                    _obs("o7", "AWS Config: fine", SG),
                ],
                "findings": [
                    _finding("f-sc7", "sc-7_obj", "o1"),
                    _finding("f-ac4", "ac-4_obj", "o2"),
                    _finding("f-au12", "au-12_obj", "o3"),
                    _finding("f-si2", "si-2_obj", "o4"),
                    _finding("f-ra5", "ra-5_obj", "o5"),
                    _finding("f-ia5", "ia-5_obj", "o6"),
                    _finding("f-ok", "cm-2_obj", "o7", state="satisfied"),
                ],
            }
        ]
    }
}


def _isso_item(uuid, title, control, description):
    return {"uuid": uuid, "title": title, "description": description,
            "props": [{"name": "security-control", "ns": "x", "value": control}], "remarks": "SYNTHETIC"}  # fmt: skip


ISSO = {
    "plan-of-action-and-milestones": {
        "metadata": {"title": "t"},
        "poam-items": [
            _isso_item("i-ssh", "SSH open", "SC-7", f"Security group {SG} allows 22."),
            _isso_item("i-flow", "Flow logs off", "AU-12", "Flow logs are not enabled on the VPC."),
        ],
    }
}


def _stig_item(uuid, title, controls, obs_uuid):
    props = [{"name": "control", "value": controls[0]}] + [
        {"name": "related-control", "value": c} for c in controls[1:]
    ]
    return {"uuid": uuid, "title": title, "description": "d", "props": props,
            "related-findings": [{"finding-uuid": f"sf-{uuid}"}],
            "related-observations": [{"observation-uuid": obs_uuid}]}  # fmt: skip


STIG = {
    "plan-of-action-and-milestones": {
        "metadata": {"title": "s"},
        "local-definitions": {
            "inventory-items": [
                {"uuid": "h-app", "description": "x", "props": [{"name": "asset-id", "value": "app01"}]},
                {"uuid": "h-web", "description": "x", "props": [{"name": "asset-id", "value": "web01"}]},
            ]
        },
        "observations": [
            {"uuid": "so-1", "subjects": [{"subject-uuid": "h-app", "type": "inventory-item"}]},
            {"uuid": "so-2", "subjects": [{"subject-uuid": "h-web", "type": "inventory-item"}]},
            {"uuid": "so-3", "subjects": [{"subject-uuid": "h-app", "type": "inventory-item"}]},
        ],
        "risks": [
            {
                "uuid": "r-patch",
                "props": [{"name": "source", "value": "ACAS: Databases"}, {"name": "cve", "value": "CVE-2099-0002"}],
            },
            {"uuid": "r-banner", "props": [{"name": "source", "value": "ACAS: Misc."}]},
            {"uuid": "r-crypto", "props": [{"name": "source", "value": "SYNTHETIC Demo OS STIG"}]},
        ],
        "poam-items": [
            {**_stig_item("s-patch", "Missing patch", ["SI-2"], "so-1"), "related-risks": [{"risk-uuid": "r-patch"}]},
            _stig_item("s-web", "Web patch", ["SI-2"], "so-2"),
            {
                **_stig_item("s-crypto", "FIPS crypto", ["AC-17(2)", "SC-13"], "so-1"),
                "related-risks": [{"risk-uuid": "r-crypto"}],
            },
            {**_stig_item("s-banner", "SSH banner", ["SI-2"], "so-3"), "related-risks": [{"risk-uuid": "r-banner"}]},
        ],
    }
}
INVENTORY = {
    "Results": [
        json.dumps({"resourceType": "AWS::EC2::Instance", "resourceId": APP, "resourceName": "app01"}),
        {"resourceType": "AWS::EC2::Instance", "resourceId": "i-1", "tags": {"Name": "web01"}},
        {"resourceType": "AWS::S3::Bucket", "resourceId": "b"},
    ]
}


@pytest.mark.parametrize(
    ("target", "expected"),
    [("ac-2_obj", "AC-2"), ("ac-17.2_smt", "AC-17(2)"), ("IA-5(1)", "IA-5(1)"), ("si-2", "SI-2"), ("odd", "ODD")],
)
def test_control_from_target(target, expected):
    assert trace.control_from_target(target) == expected


def test_weaknesses_reads_only_not_satisfied_findings():
    found = trace.weaknesses(AR, "ar.json")
    assert [w.control for w in found] == ["SC-7", "AC-4", "AU-12", "SI-2", "RA-5", "IA-5"]
    sc7 = found[0]
    assert sc7.resources == {SG} and sc7.evidence == {("AWS Config: restricted-ssh", SG)}


def test_weaknesses_resolve_inventory_subjects():
    ar = {"assessment-results": {"results": [{
        "local-definitions": {"inventory-items": [
            {"uuid": "inv", "props": [{"name": "asset-id", "value": "arn:aws:s3:::cms-demo-export-tmp"}]}]},
        "observations": [{"uuid": "o", "title": "undeclared", "subjects": [{"subject-uuid": "inv", "type": "inventory-item"}]}],
        "findings": [_finding("f", "cm-8_obj", "o")]}]}}  # fmt: skip
    (w,) = trace.weaknesses(ar, "drift.json")
    assert w.resources == {"cms-demo-export-tmp"}


def test_host_aliases_from_name_and_tags():
    assert trace.host_aliases(INVENTORY) == {"app01": APP, "web01": "i-1"}


def _plan():
    found = trace.weaknesses(AR, "ar.json")
    aliases = trace.host_aliases(INVENTORY)
    plan = trace.plan_links(found, trace.isso_items(ISSO), trace.stig_items(STIG, aliases))
    return found, plan


def test_plan_joins_in_order():
    _, plan = _plan()
    by = {(link.weakness.control, link.item.uuid): link.how for link in plan.links}
    assert by[("SC-7", "i-ssh")].startswith("control and resource (SC-7; the entry names sg-1)")
    assert by[("AU-12", "i-flow")].startswith("control only (AU-12; the entry names no resource)")
    assert by[("SI-2", "s-patch")] == "control and resource (SI-2; app01 is i-2)"
    assert ("SI-2", "s-web") not in by  # web01 isn't the finding's resource
    assert by[("AC-4", "i-ssh")] == "same evidence as SC-7 (AWS Config: restricted-ssh on sg-1)"
    assert by[("RA-5", "s-patch")].startswith("same evidence as SI-2")
    assert ("SC-13", "s-crypto") not in by  # no SC-13 finding on the hosts
    assert ("SI-2", "s-banner") not in by  # ACAS with no CVE: not a missing patch
    assert [w.control for w in plan.unplanned] == ["IA-5"]
    assert plan.notes == ["'SSH banner' matches SI-2 (si-2_obj title) on control and resource, but it's an ACAS "
                          "finding with no CVE, so it isn't treated as a missing patch and isn't linked."]  # fmt: skip


def test_stig_items_read_acas_source_and_cves():
    items = {i.uuid: i for i in trace.stig_items(STIG, trace.host_aliases(INVENTORY))}
    assert (items["s-patch"].acas, items["s-patch"].cves) == (True, ["CVE-2099-0002"])
    assert (items["s-banner"].acas, items["s-banner"].cves) == (True, [])
    assert items["s-crypto"].acas is False and items["s-web"].acas is False


def test_ambiguous_entries_and_matches_are_flagged():
    found = trace.weaknesses(AR, "ar.json")
    extra = copy.deepcopy(found[0])
    extra.resources, extra.evidence = {"sg-2"}, {("x", "sg-2")}
    entry = trace.Item("isso", "i-x", "Some SC-7 entry", ["SC-7"], set(), text="no resource named")
    plan = trace.plan_links([found[0], extra], [entry], [])
    assert plan.links == [] and "matches 2 findings" in plan.notes[0]

    stig = trace.stig_items(STIG, {"app01": APP, "web01": APP})
    plan = trace.plan_links(found, trace.isso_items(ISSO), stig)
    si2 = [link for link in plan.links if link.weakness.control == "SI-2"]
    assert len(si2) == 2 and all("2 items match" in link.how for link in si2)
    assert {link.item.uuid for link in si2} == {"s-patch", "s-web"}
    ra5 = [link for link in plan.links if link.weakness.control == "RA-5"]
    assert ra5 and all("inherits a match a person should confirm" in link.how for link in ra5)
    assert any("matches 2 STIG/ACAS items" in n for n in plan.notes)
    out = trace.apply_plan({"isso": ISSO, "stig": STIG}, plan)
    for key in ("isso", "stig"):
        assert "Note: SI-2" in out[key]["plan-of-action-and-milestones"]["metadata"]["remarks"]
    assert trace.summary(plan, found)["to_confirm"] == ["RA-5 (ra-5_obj title)", "SI-2 (si-2_obj title)"]


def test_apply_plan_copies_findings_links_items_and_records_it():
    _, plan = _plan()
    before = copy.deepcopy((ISSO, STIG))
    out = trace.apply_plan({"isso": ISSO, "stig": STIG}, plan)
    assert before == (ISSO, STIG)  # inputs untouched
    isso = out["isso"]["plan-of-action-and-milestones"]
    ssh = next(i for i in isso["poam-items"] if i["uuid"] == "i-ssh")
    assert [r["finding-uuid"] for r in ssh["related-findings"]] == ["f-sc7", "f-ac4"]
    assert [r["observation-uuid"] for r in ssh["related-observations"]] == ["o1", "o2"]
    assert "linked on control and resource" in ssh["remarks"] and ssh["remarks"].startswith("SYNTHETIC")
    copied = {f["uuid"]: f for f in isso["findings"]}
    assert copied["f-sc7"]["target"] == AR["assessment-results"]["results"][0]["findings"][0]["target"]
    assert "Copied by rmf-toolchain from ar.json" in copied["f-sc7"]["remarks"]
    assert len({o["uuid"] for o in isso["observations"]}) == len(isso["observations"])
    # the finding with no POA&M entry gets an item with only what the assessment knows
    new = isso["poam-items"][-1]
    assert new["title"] == "IA-5 not satisfied: no POA&M entry yet"
    assert new["props"] == [{"name": "security-control", "ns": NS, "value": "IA-5"}]
    assert not any(p["name"] in ("point-of-contact", "scheduled-completion-date", "severity") for p in new["props"])
    assert new["related-findings"] == [{"finding-uuid": "f-ia5"}]
    meta = isso["metadata"]["remarks"]
    assert "linked assessment findings to POA&M items" in meta and "Added one item for IA-5" in meta
    stig = out["stig"]["plan-of-action-and-milestones"]
    patch = next(i for i in stig["poam-items"] if i["uuid"] == "s-patch")
    assert [r["finding-uuid"] for r in patch["related-findings"]] == ["sf-s-patch", "f-si2", "f-ra5"]
    assert "'Missing patch' <- SI-2" in stig["metadata"]["remarks"]
    assert "Note: 'SSH banner' matches SI-2" in meta


def test_apply_plan_is_idempotent_for_shared_findings():
    _, plan = _plan()
    plan.links.append(plan.links[0])  # same link twice
    out = trace.apply_plan({"isso": ISSO, "stig": STIG}, plan)
    ssh = next(i for i in out["isso"]["plan-of-action-and-milestones"]["poam-items"] if i["uuid"] == "i-ssh")
    assert [r["finding-uuid"] for r in ssh["related-findings"]] == ["f-sc7", "f-ac4"]


def test_unplanned_findings_on_the_same_evidence_share_one_item():
    found = trace.weaknesses(AR, "ar.json")
    si2, ra5, ia5 = (next(w for w in found if w.control == c) for c in ("SI-2", "RA-5", "IA-5"))
    groups = trace.unplanned_groups([si2, ia5, ra5])
    assert [[w.control for w in g] for g in groups] == [["SI-2", "RA-5"], ["IA-5"]]
    out = trace.apply_plan({"isso": ISSO, "stig": STIG}, trace.Plan([], [si2, ra5], []))
    items = out["isso"]["plan-of-action-and-milestones"]["poam-items"]
    new = items[-1]
    assert len(items) == 3 and new["title"] == "SI-2, RA-5 not satisfied: no POA&M entry yet"
    assert [p["value"] for p in new["props"]] == ["SI-2", "RA-5"]
    assert [r["finding-uuid"] for r in new["related-findings"]] == ["f-si2", "f-ra5"]
    assert "same evidence, so they're one item" in new["remarks"]


def test_summary_counts():
    found, plan = _plan()
    info = trace.summary(plan, found)
    assert info["findings"] == 6 and info["linked"] == 5 and info["unplanned"] == 1 and info["unplanned_items"] == 1
    assert info["links_by_join"] == {"control only": 1, "control and resource": 2, "same evidence": 2}
    assert info["unplanned_findings"] == ["IA-5 (ia-5_obj title)"] and info["to_confirm"] == []
    assert {link["join"].split(" (")[0] for link in info["links"]} == {"control only", "control and resource",
                                                                      "same evidence as SC-7", "same evidence as SI-2"}  # fmt: skip


def test_no_links_no_remarks():
    plan = trace.Plan([], [], ["a note with nothing linked"])
    out = trace.apply_plan({"isso": ISSO, "stig": STIG}, plan)
    assert "remarks" not in out["isso"]["plan-of-action-and-milestones"]["metadata"]
