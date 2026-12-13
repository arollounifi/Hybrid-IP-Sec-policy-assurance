"""Expected versus observed verdicts for every scenario (I08).

Run from the package root:

    python3 results/verdicts.py harvest ROOT   # add the auditor columns to the benchmark datasets
    python3 results/verdicts.py build          # write policy-verdicts.csv and verdict-summary.csv

`harvest` reads the do-tests console logs named in the `console` column of the
benchmark datasets; ROOT is prepended to those absolute paths ("/" on the KVM
host, or the directory a copy of them was unpacked into).

Positive class: "the SA in use violates the policy". FAIL is a positive
prediction, PASS a negative one, INSUFFICIENT_EVIDENCE an abstention. The
expected verdict and the presence of a violation come from the scenario
configuration (proposals offered by both peers) and the policy, not from the
tool; `ke_swanctl` cross-checks them against what strongSwan reports.
"""

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

RESULTS = Path(__file__).resolve().parent
PERF = RESULTS / "performance"
ESTABLISHMENT = PERF / "benchmark-establishment-600.csv"
REKEY = PERF / "benchmark-rekey-20.jsonl"
CHILD_SERIES = PERF / "benchmark-child-rekey-i07-10.jsonl"
RUN = "evidence/20261212-1704-52-verdict-matrix"

MARKERS = {"PQC_AUDIT_HOME_PASS": "PASS", "PQC_AUDIT_FALLBACK_PASS": "FAIL"}
EXPECTED_BY_PROFILE = {"hybrid": "PASS", "classical": "FAIL"}
FAIL_MARK = "~~~~~~~ FAIL ~~~~~~~"


# --- harvest -----------------------------------------------------------------

def read_console(root, path):
    log = (Path(root) / path.lstrip("/")).read_text(errors="replace")
    test = log.split("\nTEST\n", 1)[-1].split("\nPOST-TEST\n", 1)[0]
    line = re.search(r"^list-sa event \{home \{.*$", test, re.M)
    ke = ""
    if line:
        ike_part = line.group(0).split("child-sas")[0]
        dh = re.search(r" dh-group=(\S+)", ike_part)
        ake = re.search(r" ake1=(\S+)", ike_part)
        ke = (dh.group(1) if dh else "") + ("+" + ake.group(1) if ake else "")
    # The echoed command line also contains the marker: require it alone on a line.
    verdicts = [v for m, v in MARKERS.items() if re.search(rf"^{m}$", test, re.M)]
    return {
        "ke_swanctl": ke,
        "audit_verdict": verdicts[0] if len(verdicts) == 1 else "MISSING",
        "failed_assertions": log.count(FAIL_MARK),
    }


def harvest(root):
    with ESTABLISHMENT.open(newline="") as file:
        reader = csv.DictReader(file)
        rows = list(reader)
        base = [f for f in reader.fieldnames or [] if f not in HARVEST_COLUMNS]
    for row in rows:
        found = read_console(root, row["console"])
        row.update(found)
        row["expected_verdict"] = EXPECTED_BY_PROFILE[row["profile"]]
        row["audit_as_expected"] = found["audit_verdict"] == row["expected_verdict"]
    with ESTABLISHMENT.open("w", newline="") as file:
        writer = csv.DictWriter(file, base + HARVEST_COLUMNS, lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(rows)

    records = [json.loads(line) for line in REKEY.read_text().splitlines() if line.strip()]
    for record in records:
        found = read_console(root, record["console"])
        record["audit_before_rekey"] = found["audit_verdict"]
        record["failed_assertions"] = found["failed_assertions"]
    REKEY.write_text("".join(json.dumps(r) + "\n" for r in records))

    counts = Counter((r["profile"], r["audit_verdict"], r["failed_assertions"]) for r in rows)
    print(f"{ESTABLISHMENT.name}: {sum(r['audit_as_expected'] for r in rows)}/{len(rows)} "
          f"auditor verdicts as expected; {dict(counts)}")
    print(f"{REKEY.name}: {sum(r['audit_before_rekey'] == 'PASS' for r in records)}/"
          f"{len(records)} pre-rekey audits PASS")


HARVEST_COLUMNS = ["ke_swanctl", "expected_verdict", "audit_verdict",
                   "audit_as_expected", "failed_assertions"]


# --- cases ---------------------------------------------------------------------

TOOL_NOW = "pqc-audit 0.2.0.dev0 (Delivery v2)"
TOOL_DELIVERED = "pqc-audit delivered 6 Dec (0.1.0)"
TOOL_EARLY = "pqc-audit before 6 Dec (no version stamp)"


def kvm(case, scenario, file, policy, sa, violation, expected, basis, ike=None):
    return dict(case=case, scenario=scenario, environment="KVM carol-moon",
                source=("json", f"{RUN}/{scenario}/{file}", ike), policy=policy, sa=sa,
                violation=violation, expected=expected, basis=basis)


HYBRID = "both peers offer X25519 + ML-KEM-768 for IKE"
CLASSICAL = "both peers offer X25519 only for IKE"

CASES = [
    # One fresh KVM run of every scenario with the Delivery v2 tool (run 20261212-1704-52).
    kvm("hybrid_required", "rw-pqc-audit-hybrid", "carol-tmp__rw-pqc-audit-hybrid.e0CEgz.json",
        "hybrid-required", "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("pq_optional_fallback", "rw-pqc-audit-fallback",
        "carol-tmp__rw-pqc-audit-fallback.zV35oq.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "yes", "FAIL",
        "carol offers hybrid then classical, moon classical only: no ML-KEM-768"),
    dict(case="ike_mismatch", scenario="rw-pqc-audit-ike-mismatch", environment="KVM carol-moon",
         source=("marker", f"{RUN}/rw-pqc-audit-ike-mismatch/console.log", "PQC_AUDIT_NO_SA", "NO_SA"),
         policy="hybrid-required", sa="none (IKE_SA_INIT rejected)", violation="prevented",
         expected="NO_SA",
         basis="carol requires hybrid, moon offers classical only: N(NO_PROP); see negotiation-outcomes.csv"),
    dict(case="initial_child", scenario="rw-pqc-audit-initial-child", environment="KVM carol-moon",
         source=("console_json", f"{RUN}/rw-pqc-audit-initial-child/console.log",
                 "PQC_INITIAL_CHILD_EXPECTATION_MET "),
         policy="hybrid-child-required", sa="first CHILD (from IKE_AUTH)", violation="undecidable",
         expected="INSUFFICIENT_EVIDENCE",
         basis="ESP offers X25519 + ML-KEM-768, but the first CHILD has no exchange of its own"),
    kvm("child_mismatch_before_rekey", "rw-pqc-audit-child-mismatch",
        "carol-tmp__pqc-child-mismatch-dbdyty3c__before.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("child_mismatch_after_rejected_rekey", "rw-pqc-audit-child-mismatch",
        "carol-tmp__pqc-child-mismatch-dbdyty3c__after.json", "hybrid-required",
        "same IKE SA and CHILD (rekey refused with NO_PROPOSAL_CHOSEN)", "no", "PASS", HYBRID),
    kvm("rekeyed_child_without_ke_initial", "rw-pqc-audit-child-rekey-nopfs",
        "carol-tmp__pqc-child-stage-2vkxee6l__before.json", "hybrid-child-required",
        "first CHILD", "undecidable", "INSUFFICIENT_EVIDENCE",
        "first CHILD keys come from the IKE SA"),
    kvm("rekeyed_child_without_ke", "rw-pqc-audit-child-rekey-nopfs",
        "carol-tmp__pqc-child-stage-2vkxee6l__after.json", "hybrid-child-required",
        "CHILD #2 (CREATE_CHILD_SA rekey)", "yes", "FAIL",
        "both peers offer ESP without key exchange"),
    kvm("negative_policy_initial", "rw-pqc-audit-negative-policy",
        "carol-tmp__pqc-negative-policy-fk8muxn2__before-negative.json", "child-negative-test",
        "first CHILD", "undecidable", "INSUFFICIENT_EVIDENCE",
        "first CHILD keys come from the IKE SA"),
    kvm("negative_policy_paired_positive", "rw-pqc-audit-negative-policy",
        "carol-tmp__pqc-negative-policy-fk8muxn2__after-positive.json", "hybrid-child-required",
        "CHILD #2 (rekey with X25519 + ML-KEM-768)", "no", "PASS",
        "ESP X25519 + ML-KEM-768 on both peers"),
    kvm("negative_policy", "rw-pqc-audit-negative-policy",
        "carol-tmp__pqc-negative-policy-fk8muxn2__after-negative.json", "child-negative-test",
        "same CHILD #2", "yes", "FAIL",
        "policy requires ML-KEM-1024 for the CHILD, ML-KEM-768 negotiated"),
    kvm("bench_classical_baseline", "rw-pqc-bench-classical",
        "carol-tmp__rw-pqc-audit-fallback.gWopa4.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "yes", "FAIL", CLASSICAL),
    kvm("bench_classical_delay50", "rw-pqc-bench-classical-delay50",
        "carol-tmp__rw-pqc-audit-fallback.pU9dn0.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "yes", "FAIL", CLASSICAL),
    kvm("bench_classical_delay50_loss1", "rw-pqc-bench-classical-delay50-loss1",
        "carol-tmp__rw-pqc-audit-fallback.ifNLEX.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "yes", "FAIL", CLASSICAL),
    kvm("bench_hybrid_baseline", "rw-pqc-bench-hybrid",
        "carol-tmp__rw-pqc-audit-hybrid.LV7aL5.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("bench_hybrid_delay50", "rw-pqc-bench-hybrid-delay50",
        "carol-tmp__rw-pqc-audit-hybrid.cehx5F.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("bench_hybrid_delay50_loss1", "rw-pqc-bench-hybrid-delay50-loss1",
        "carol-tmp__rw-pqc-audit-hybrid.t8hYLx.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("ike_rekey_before", "rw-pqc-bench-ike-rekey",
        "carol-tmp__pqc-ike-rekey-zk_wf7se__before.json", "hybrid-required",
        "IKE SA #1", "no", "PASS", HYBRID),
    kvm("ike_rekey_new_sa", "rw-pqc-bench-ike-rekey",
        "carol-tmp__pqc-ike-rekey-zk_wf7se__after.json", "hybrid-required",
        "IKE SA #2 (after rekey)", "no", "PASS", HYBRID, ike="2"),
    kvm("child_rekey_before", "rw-pqc-bench-child-rekey",
        "carol-tmp__pqc-child-rekey-3s16mti___before.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    kvm("child_rekey_during_overlap", "rw-pqc-bench-child-rekey",
        "carol-tmp__pqc-child-rekey-3s16mti___tool-validated.json", "hybrid-child-required",
        "CHILD #2 while #1 DELETED is still listed", "no", "PASS",
        "ESP X25519 + ML-KEM-768 on both peers"),
    kvm("audit_overhead", "rw-pqc-bench-audit-overhead",
        "carol-tmp__rw-pqc-audit-hybrid.hly7oJ.json", "hybrid-required",
        "IKE SA #1 + first CHILD", "no", "PASS", HYBRID),
    dict(case="mlkem_child_rekey", scenario="rw-mlkem-child-rekey", environment="KVM carol-moon",
         source=("marker", f"{RUN}/rw-mlkem-child-rekey/console.log", None, "N/A"),
         policy="-", sa="-", violation="n/a", expected="N/A",
         basis="strongSwan-only check of the CHILD rekey proposal; pqc-audit is not run"),

    # Benchmark datasets (delivered tool), one auditor check per run.
    *[dict(case=f"benchmark_{profile}_{condition}", scenario=f"rw-pqc-bench-{profile}"
           + {"baseline": "", "delay50": "-delay50", "delay50_loss1": "-delay50-loss1"}[condition],
           environment="KVM carol-moon", source=("establishment", profile, condition),
           policy="hybrid-required", sa="IKE SA + first CHILD, every run",
           violation="yes" if profile == "classical" else "no",
           expected=EXPECTED_BY_PROFILE[profile], tool=TOOL_DELIVERED,
           basis=CLASSICAL if profile == "classical" else HYBRID)
       for profile in ("classical", "hybrid")
       for condition in ("baseline", "delay50", "delay50_loss1")],
    dict(case="benchmark_ike_rekey", scenario="rw-pqc-bench-ike-rekey", environment="KVM carol-moon",
         source=("rekey", "ike_rekey"), policy="hybrid-required", sa="new IKE SA after each rekey",
         violation="no", expected="PASS", tool=TOOL_DELIVERED, basis=HYBRID),
    dict(case="benchmark_child_rekey", scenario="rw-pqc-bench-child-rekey",
         environment="KVM carol-moon", source=("rekey", "child_rekey"),
         policy="hybrid-child-required", sa="new CHILD once it is the only one listed",
         violation="no", expected="PASS", tool=TOOL_DELIVERED,
         basis="ESP X25519 + ML-KEM-768 on both peers"),
    dict(case="benchmark_child_rekey_overlap", scenario="rw-pqc-bench-child-rekey",
         environment="KVM carol-moon", source=("series", "benchmark-child-rekey-i07-10.jsonl"),
         policy="hybrid-child-required", sa="new CHILD while the old one is still listed",
         violation="no", expected="PASS", tool="pqc-audit 0.2.0.dev0 at the I07 commit",
         basis="ESP X25519 + ML-KEM-768 on both peers"),

    # Archived before the KVM evidence run (vm1/vm2 manual tests and the first KVM test).
    dict(case="manual_classical", scenario="manual", environment="vm1-vm2",
         source=("json", "evidence/classical.json", None), policy="hybrid-required",
         sa="IKE SA classical", violation="yes", expected="FAIL", tool=TOOL_EARLY,
         basis="both VMs configured with X25519 only"),
    dict(case="manual_hybrid", scenario="manual", environment="vm1-vm2",
         source=("json", "evidence/hybrid-regression.json", None), policy="hybrid-required",
         sa="IKE SA hybrid", violation="no", expected="PASS", tool=TOOL_EARLY,
         basis="both VMs configured with X25519 + ML-KEM-768"),
    dict(case="manual_pq_optional", scenario="manual", environment="vm1-vm2",
         source=("json", "evidence/optional-pq-fallback.json", None), policy="hybrid-required",
         sa="IKE SA hybrid (fallback)", violation="yes", expected="FAIL", tool=TOOL_EARLY,
         basis="initiator hybrid then classical, responder classical only"),
    dict(case="first_kvm_initial_child", scenario="rw-pqc-audit-initial-child",
         environment="KVM carol-moon", source=("json", "evidence/initial-child-evidence.json", None),
         policy="hybrid-child-required", sa="first CHILD", violation="undecidable",
         expected="INSUFFICIENT_EVIDENCE", tool=TOOL_EARLY,
         basis="first CHILD keys come from the IKE SA"),
    dict(case="manual_negative_policy", scenario="manual", environment="vm1-vm2",
         source=("reported", "FAIL", "progress report 4, section 79.2 (no JSON archived)"),
         policy="child-negative-test", sa="rekeyed CHILD (ML-KEM-768)", violation="yes",
         expected="FAIL", tool=TOOL_EARLY,
         basis="superseded by case negative_policy (KVM, JSON archived)"),

    # Delivered tool replayed offline on raw VICI captures from the bench (I06, I07).
    dict(case="delivered_rekeyed_child_without_ke", scenario="rw-pqc-audit-child-rekey-nopfs",
         environment="offline replay", source=("replay", "INSUFFICIENT_EVIDENCE"),
         policy="hybrid-child-required", sa="CHILD #2 (rekey without KE)", violation="yes",
         expected="FAIL", tool=TOOL_DELIVERED,
         basis="capture pqc-audit/tests/fixtures/kvm-nopfs-after-rekey.json; fixed by I06"),
    dict(case="delivered_overlap_child_required", scenario="rw-pqc-bench-child-rekey",
         environment="offline replay", source=("replay", "INSUFFICIENT_EVIDENCE"),
         policy="hybrid-child-required", sa="evaluated CHILD #1 DELETED instead of #2",
         violation="no", expected="PASS", tool=TOOL_DELIVERED,
         basis="capture kvm-rekey-overlap.json carol_child_old_deleted; fixed by I07"),
    dict(case="delivered_overlap_negative_policy", scenario="rw-pqc-audit-negative-policy",
         environment="offline replay", source=("replay", "INSUFFICIENT_EVIDENCE"),
         policy="child-negative-test", sa="evaluated CHILD #1 DELETED instead of #2",
         violation="yes", expected="FAIL", tool=TOOL_DELIVERED,
         basis="capture kvm-rekey-overlap.json carol_child_old_deleted; fixed by I07"),
]


# --- build -----------------------------------------------------------------------

def classify(violation, observed):
    if violation == "prevented":
        return "NO_SA" if observed == "NO_SA" else "ERROR"
    if violation == "n/a":
        return "N/A"
    if violation == "undecidable":
        return "ABSTAIN" if observed == "INSUFFICIENT_EVIDENCE" else "WRONG_DECISION"
    if observed == "INSUFFICIENT_EVIDENCE":
        return "FN" if violation == "yes" else "ABSTAIN_UNNECESSARY"
    return {("yes", "FAIL"): "TP", ("no", "PASS"): "TN",
            ("no", "FAIL"): "FP", ("yes", "PASS"): "FN"}.get((violation, observed), "ERROR")


def evaluation_of(data, ike=None):
    reports = [r for r in data["reports"]
               if r["ike_sa"]["state"] == "ESTABLISHED"
               and (ike is None or r["ike_sa"]["unique_id"] == ike)]
    if len(reports) != 1:
        raise ValueError(f"expected one ESTABLISHED IKE SA, found {len(reports)}")
    return reports[0]["policy_evaluation"], data.get("tool_version")


def observe(case):
    """Return (observed verdict per run, check counts, tool, evidence)."""
    kind, *args = case["source"]
    if kind in ("json", "console_json"):
        path = RESULTS / args[0]
        if kind == "json":
            data = json.loads(path.read_text())
        else:
            line = next(l for l in path.read_text().splitlines() if l.startswith(args[1]))
            data = json.loads(line[len(args[1]):])
        evaluation, version = evaluation_of(data, args[1] if kind == "json" else None)
        counts = Counter(c["verdict"] for c in evaluation["checks"])
        tool = TOOL_NOW if version == "0.2.0.dev0" else case.get("tool", TOOL_EARLY)
        if version:
            tool += f", source {data['tool_source_sha256'][:12]}"
        return [evaluation["overall_verdict"]], counts, tool, args[0]
    if kind == "marker":
        path = RESULTS / args[0]
        text = path.read_text()
        if args[1] is not None:
            found = re.search(rf"^{args[1]}$", text, re.M) is not None
            observed = args[2] if found else "MISSING"
        else:
            observed = args[2]
        failed = text.count(FAIL_MARK)
        return [observed if not failed else "ERROR"], Counter(), TOOL_NOW, args[0]
    if kind == "establishment":
        profile, condition = args
        with ESTABLISHMENT.open(newline="") as file:
            rows = [r for r in csv.DictReader(file)
                    if r["profile"] == profile and r["condition"] == condition]
        return ([r["audit_verdict"] for r in rows], Counter(), case["tool"],
                f"performance/{ESTABLISHMENT.name} (audit_verdict; console logs on the KVM host)")
    if kind == "rekey":
        records = [json.loads(l) for l in REKEY.read_text().splitlines() if l.strip()]
        records = [r for r in records if r["operation"] == args[0]]
        return ([r["policy"] if r["failed_assertions"] == 0 else "ERROR" for r in records],
                Counter(), case["tool"], f"performance/{REKEY.name}")
    if kind == "series":
        records = [json.loads(l) for l in (PERF / args[0]).read_text().splitlines() if l.strip()]
        observed = ["PASS" if r["tool_validated_new_child_ms"] is not None
                    and r["children_listed_at_tool_validation"] == 2 else "MISSING"
                    for r in records]
        return observed, Counter(), case["tool"], f"performance/{args[0]}"
    if kind == "reported":
        return [args[0]], Counter(), case["tool"], args[1]
    if kind == "replay":
        return [args[0]], Counter(), case["tool"], "FIXES.md (I06, I07) and pqc-audit/tests"
    raise ValueError(kind)


SUMMARY_GROUPS = [
    ("KVM run 20261212-1704-52, Delivery v2 tool, one evaluation per case",
     lambda c: c["source"][0] in ("json", "marker", "console_json") and c["environment"].startswith("KVM")
     and c.get("tool") is None),
    ("benchmark runs, delivered tool (600 establishments + 20 rekeys)",
     lambda c: c["source"][0] in ("establishment", "rekey")),
    ("CHILD rekey series during the overlap, tool at the I07 commit",
     lambda c: c["source"][0] == "series"),
    ("archived before the KVM evidence run (vm1-vm2 and first KVM test)",
     lambda c: c["case"].startswith(("manual_", "first_kvm_")) and c["source"][0] != "reported"),
    ("delivered tool replayed on bench captures",
     lambda c: c["source"][0] == "replay"),
]
OUTCOMES = ["TP", "TN", "FP", "FN", "ABSTAIN", "ABSTAIN_UNNECESSARY", "WRONG_DECISION",
            "NO_SA", "N/A", "ERROR"]


def build():
    rows = []
    for case in CASES:
        observed, counts, tool, evidence = observe(case)
        outcomes = Counter(classify(case["violation"], o) for o in observed)
        if case["source"][0] == "reported":
            # Confirmed verbally in a progress report, no JSON: not counted.
            outcomes = Counter({"NOT_COUNTED": len(observed)})
        main = outcomes.most_common(1)[0][0]
        rows.append({
            "case": case["case"],
            "scenario": case["scenario"],
            "environment": case["environment"],
            "policy": case["policy"],
            "sa_evaluated": case["sa"],
            "violation_present": case["violation"],
            "expected": case["expected"],
            "observed": "/".join(sorted(set(observed))),
            "matches_expected": all(o == case["expected"] for o in observed),
            "classification": main if len(outcomes) == 1 else
            " ".join(f"{k}={v}" for k, v in sorted(outcomes.items())),
            "runs": len(observed),
            "runs_as_expected": sum(o == case["expected"] for o in observed),
            "pass_checks": counts.get("PASS", "") if counts else "",
            "fail_checks": counts.get("FAIL", "") if counts else "",
            "insufficient_evidence_checks": counts.get("INSUFFICIENT_EVIDENCE", "") if counts else "",
            "tool": tool,
            "evidence": evidence,
            "basis": case["basis"],
            "_outcomes": outcomes,
            "_case": case,
        })

    fields = [k for k in rows[0] if not k.startswith("_")]
    with (RESULTS / "policy-verdicts.csv").open("w", newline="") as file:
        writer = csv.DictWriter(file, fields, extrasaction="ignore", lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(rows)

    summary = []
    for name, selected in SUMMARY_GROUPS:
        total = Counter()
        for row in rows:
            if selected(row["_case"]):
                total.update(row["_outcomes"])
        tp, tn, fp, fn = (total[k] for k in ("TP", "TN", "FP", "FN"))
        decidable = tp + tn + fp + fn + total["ABSTAIN_UNNECESSARY"]
        summary.append({
            "scope": name,
            **{k: total[k] for k in OUTCOMES},
            "detection_rate": f"{tp / (tp + fn):.3f}" if tp + fn else "",
            "false_alarm_rate": f"{fp / (fp + tn):.3f}" if fp + tn else "",
            "accuracy_decidable": f"{(tp + tn) / decidable:.3f}" if decidable else "",
        })
    with (RESULTS / "verdict-summary.csv").open("w", newline="") as file:
        writer = csv.DictWriter(file, list(summary[0]), lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(summary)

    width = max(len(r["case"]) for r in rows)
    for row in rows:
        print(f"{row['case']:<{width}}  {row['expected']:<22} {row['observed']:<22} "
              f"{row['classification']:<8} {row['runs_as_expected']}/{row['runs']}")
    print()
    for line in summary:
        counts = ", ".join(f"{k}={line[k]}" for k in OUTCOMES if line[k])
        print(f"{line['scope']}: {counts}; DR={line['detection_rate'] or '-'} "
              f"FAR={line['false_alarm_rate'] or '-'} ACC={line['accuracy_decidable'] or '-'}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "harvest":
        harvest(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "build":
        build()
    else:
        sys.exit(__doc__)
