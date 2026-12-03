# Design notes

Plain-language notes on why rmf-toolchain works the way it does. Written to be easy to
explain out loud.

## What it is, in one sentence

A pipeline that takes one made-up system through every RMF step using seven separate
tools, passes OSCAL documents from one to the next, and checks on every push that the
result is a valid, consistent package.

## Why build it

Each tool proves something on its own: you can categorize a system, generate an SSP,
assess controls, build a POA&M, check a package. But the hard part of RMF in practice is
the handoff. A categorization memo says Moderate while the SSP still says Low. The POA&M
uses a different system name. The assessment covered 22 controls and the baseline has 340.
These problems usually surface late, in front of the AO. Running the handoffs as code
makes them surface on every push instead.

## How it's put together

- **`pipeline.py`** runs the eight steps in order. Each step calls a tool's real command
  line, writes the tool's output and a `log.txt` with the exact
  command, and records a one-line result. If a tool exits with an unexpected code, the
  pipeline stops and says which step failed.
- **`stitch.py`** holds two edits the pipeline makes to the tools' output: copying the
  categorization into the SSP, and setting each POA&M's system ID to the SSP's.
- **`trace.py`** links each not-satisfied assessment finding to the POA&M item that
  addresses it (see [Before and after](#before-and-after-closing-the-handoff-gaps)).
  Every edit from both files is written into the documents' metadata remarks, so a
  reviewer can see what the toolchain changed and why.
- **`report.py`** validates every JSON file the run produced against NIST's OSCAL schema
  for its model, and writes `out/README.md` and `out/summary.json`. In GitHub Actions the
  same summary goes on the run page.

## Choices and the reasons for them

**Real command lines, not imports.** If the pipeline imported each tool's Python
functions, it could pass while the documented CLI was broken. Calling the CLI tests what
a user would actually run.

**Pinned versions.** The pipeline installs each tool from a release tag. Without pins, a
change in one tool could silently change every result here. The pins file lists the
commit for each tag, and CI checks that each tag still points at that commit.

**Fixed date.** POA&M due dates and "overdue" checks depend on today's date. The pipeline
uses a fixed `--as-of` date (2026-11-17) by default, so the same inputs always give the
same outputs. You can pass another date.

**Validate everything.** The pipeline doesn't trust that a tool's output is valid OSCAL
just because the tool says so. It downloads NIST's schemas in CI, checks their SHA-256
values, and validates all 12 documents.

**Small, visible glue.** It would be easy to "fix" the tools' outputs until the readiness
check came out clean. That would hide real gaps. The pipeline only joins the documents;
everything else, including the gaps, is what the tools actually produced.

## Reading the result

The readiness check comes out NEEDS WORK, and that's the honest answer. The SSP was
generated from infrastructure, so it has statements for 20 controls while the selected
baseline has 340. The checker lists each gap. Those are the places where a person (the
ISSO, the control owners, the assessor) still has to do the work.

The score is a measure of the package, not of the system's security, and not an
authorization decision. Only the AO decides.

## Before and after: closing the handoff gaps

**What was lost in the handoff.** The first run reported 5 not-satisfied findings with no
POA&M item (TRC-001) and 8 POA&M items with no finding (TRC-002). Neither was a problem
with the demo system. Both came from how the tools hand off:

- Nothing told the checker which POA&M item covered which finding, so it guessed by
  control. One AWS Config rule often fails several controls at once: the password policy
  fails AC-2 and IA-5, and flow logs being off fails AU-2, AU-12 and SI-4. The ISSO's POA&M
  lists each weakness once, under one control, so the other controls looked untracked.
- The STIG and ACAS results only existed inside the STIG POA&M. No Assessment Results
  document held them, so a POA&M item for AC-8 had no finding to point at.
- Matching on control alone also made links that weren't real: the STIG item for FIPS
  crypto on the OS hosts "matched" the AWS SC-13 finding about the log bucket.

**How it was closed.**

1. stig-poam-builder 0.2.0 writes the STIG review as OSCAL Assessment Results. Open checks
   use the same observation and finding UUIDs as its POA&M, so each STIG and ACAS item
   points at its own finding.
2. `trace.py` links each AWS Config and boundary finding to a POA&M item, in this order:
   an ISSO entry on the same control (and resource, when the entry names one); a STIG or
   ACAS item on the same control and the same resource, with hosts matched to AWS
   instance IDs through their Name tags; or the same evidence as a finding already linked
   (same AWS Config rule on the same resource). An ACAS item only counts if it lists a
   CVE, because stig-poam-builder files every ACAS finding under SI-2, and a version
   banner on the same host isn't a missing patch.
   Findings none of these links get one new POA&M item per weakness, with only what the
   assessment knows.

   Of the 12 AWS Config and boundary findings, 10 linked to an existing item, one link
   each: 2 on control only, 3 on control and resource, 5 on shared evidence. The other 2,
   SI-2 and RA-5, both rest on AWS Systems Manager reporting 2 missing security patches on
   app01. No ISSO entry covers them, and none of the three ACAS items on app01 lists a CVE,
   so they share one new item.
3. Each link copies the finding and its observations into the POA&M with their original
   UUIDs, adds them to the item's related-findings and related-observations, and is
   written in the POA&M's metadata remarks, the item's remarks, and `6-poam/trace.json`.

**The result** (same inputs, same `--as-of` date):

| | Before | After |
|---|---|---|
| Readiness | NEEDS WORK, 80.9 | NEEDS WORK, 84.1 |
| CTRL-001 baseline controls with no SSP statement | 320 | 320 |
| CTRL-004 SSP says implemented, assessment says not | 10 | 13 |
| TRC-001 findings with no POA&M item | 5 | 0 |
| TRC-002 POA&M items with no finding | 8 | 0 |
| POAM-001 POA&M items with no due date | 0 | 1 |
| RISK-001 open Critical/High weaknesses | 7 | 7 |

The score went up because TRC-001 and TRC-002 now pass, and because the STIG review counts
as an assessment: 6 more baseline controls are assessed (AR-002 went from 318 unassessed
to 312). It also surfaced 3 real conflicts the first run couldn't see: the SSP says AC-3,
AU-9 and SC-8 are implemented, and the STIG checklists have open checks for them (CTRL-004
went from 10 to 13). The 7 open Critical and High weaknesses didn't change, because the
demo system didn't change. The new app01 patch item takes a little back (84.5 before the
CVE rule, 84.1 after): it has no due date, owner, milestones or severity, and the check
counts each one.

**What still needs a person.**

- 320 baseline controls need implementation statements. That's SSP writing, not glue.
- 13 controls need either a fix or an SSP status change. Each has a POA&M item now.
- The 15 STIG and ACAS items need a point of contact and dated milestones.
- The new item for the missing patches on app01 needs an owner, milestones, a due date
  and a severity.
- 2 links are only as good as the data: the ISSO's flow-log and password-policy entries
  don't name a resource, so they're linked on control alone.
- The CVE rule is a stand-in. The sample scan has no patch publication dates and the same
  solution text on every plugin, so a CVE is the only sign that an ACAS item is a missing
  patch. A real missing-patch plugin with no CVE would be left unlinked; `trace.json` lists
  every ACAS item the rule skipped, so a person can check.
- 5 assessed AWS resources (the account, the VPC, the security group, an instance, the log
  bucket) aren't SSP inventory items under the same IDs (REF-002). That's another
  handoff, between the SSP generator and the validator, and it's still open.

## What I'd do next

- A second sample system that comes out READY FOR REVIEW, to show the gate passing.
- Close REF-002: have the validator and the SSP generator agree on resource IDs, so
  assessed resources match SSP inventory items.
- Map ACAS plugins to controls individually (and read patch publication dates), so SI-2
  stops being a catch-all and the CVE rule isn't needed.
- Run the Monitor step on a schedule against several inventories and feed the results
  into continuous-monitoring-dashboard.
