"""Command line entry point: ``aiqf <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aiqf.scenarios import ROOT


def _pem(public) -> str:
    from cryptography.hazmat.primitives import serialization

    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aiqf", description="Enterprise Data Intelligence & AI Quality Fabric")
    ap.add_argument("--data", default=str(ROOT / "data"))
    ap.add_argument("--models", default=str(ROOT / "artifacts" / "models"))
    ap.add_argument("--reports", default=str(ROOT / "reports"))
    ap.add_argument("--ledger", default=str(ROOT / "artifacts" / "governance.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="generate data, train+gate models, run quality, write evidence + dashboard")
    b.add_argument("--rows", type=int, default=3000)
    b.add_argument("--if-missing", action="store_true",
                   help="do nothing if an estate already exists (never wipe an existing audit trail on restart)")
    sub.add_parser("generate", help="generate synthetic enterprise data only")
    sub.add_parser("gate", help="exit non-zero if any model card failed its release gate (CI)")
    q = sub.add_parser("quality", help="run quality checks against the configured backend (AIQF_BACKEND=trino|local)")
    q.add_argument("--json", action="store_true")
    sub.add_parser("monitor-trino", help="cluster, query and resource-group health from Trino system tables")
    j = sub.add_parser("ingest-junit", help="append a JUnit XML report to lake/test_results")
    j.add_argument("xml")
    j.add_argument("--run-id", required=True)
    sub.add_parser("render-sql", help="regenerate PostgreSQL init + Trino lake DDL from code and data")
    sub.add_parser("render-diagrams", help="regenerate docs/architecture.svg and the pathway diagrams")
    s = sub.add_parser("serve", help="run the governed model API")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--host", default="127.0.0.1", help="bind address (default loopback; use 0.0.0.0 in a container)")
    cer = sub.add_parser("certify", help="issue signed certificates for models whose release gate passed")
    cer.add_argument("--revoke", metavar="CERTIFICATE_ID", help="revoke a certificate instead (takes effect at once)")
    cer.add_argument("--by", help="who revokes (required with --revoke)")
    cer.add_argument("--reason", help="why (required with --revoke)")
    pol = sub.add_parser("policy", help="approve (lock) or check the policy files in force")
    pol.add_argument("action", choices=["lock", "check"])
    pol.add_argument("--by", help="approver recorded in the lock (required for lock)")
    rc = sub.add_parser("receipts", help="verify the decision-receipt chain or replay one receipt")
    rc.add_argument("action", choices=["verify", "replay", "list", "export", "rotate-key", "revoke-key"])
    rc.add_argument("receipt_id", nargs="?")
    rc.add_argument("--db", default=str(ROOT / "artifacts" / "receipts.db"))
    rc.add_argument("--public-key", help="receipt signer public key (PEM); default: the keyring / local key")
    rc.add_argument("--keyring", help="receipt keyring (default: next to the receipt key)")
    rc.add_argument("--out", help="export: bundle directory")
    rc.add_argument("--key-id", help="revoke-key: the compromised key")
    rc.add_argument("--compromised-after", help="revoke-key: ISO time from which its signatures are untrusted")
    rc.add_argument("--reason", help="revoke-key: why")
    bk = sub.add_parser("backup", help="consistent signed backup, verification and restore of the evidence stores")
    bk.add_argument("action", choices=["create", "verify", "restore"])
    bk.add_argument("path", nargs="?", help="verify/restore: the backup directory")
    bk.add_argument("--out", default=str(ROOT / "backups"), help="create: parent directory for backups")
    bk.add_argument("--receipts-db", help="default: <models>/../receipts.db")
    bk.add_argument("--by", help="restore: operator performing the restore (recorded in the recovery receipt)")
    bk.add_argument("--trusted-keyring", help="independent trust anchor (default: the live keyring in the trust dir)")
    ini = sub.add_parser("init-secrets", help="generate all stack credentials (idempotent; --force rotates)")
    ini.add_argument("--force", action="store_true")
    k = sub.add_parser("keys", help="manage hashed API keys")
    k.add_argument("action", choices=["create", "list", "revoke"])
    k.add_argument("--key-id", help="credential to revoke")
    k.add_argument("--by", help="who revokes")
    k.add_argument("--reason", help="why it is revoked")
    k.add_argument("--file", default=str(ROOT / "secrets" / "api_keys.json"))
    k.add_argument("--actor")
    k.add_argument("--role")
    k.add_argument("--expires", help="YYYY-MM-DD")
    cpp = sub.add_parser("cp", help="regulatory control plane: init, demo estate, serve, admin credentials")
    cpp.add_argument("action", choices=["init", "demo", "serve", "credential", "probe"])
    cpp.add_argument("--db", default=str(ROOT / "artifacts" / "controlplane.db"))
    cpp.add_argument("--key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    cpp.add_argument("--out", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    cpp.add_argument("--receipts-db", help="demo: also bridge this governed-API receipt store into the control plane")
    cpp.add_argument("--org", help="credential: organisation")
    cpp.add_argument("--role", help="credential: role")
    cpp.add_argument("--actor", help="credential: person or service")
    cpp.add_argument("--port", type=int, default=8100)
    cpp.add_argument("--host", default="127.0.0.1")
    cpp.add_argument("--probe-seconds", type=float, default=60,
                     help="serve: challenge every operator-hosted evidence node this often (0 = off)")
    cpp.add_argument("--node-port", type=int, default=8200,
                     help="demo: port the operator-hosted evidence node will be served on (aiqf node serve)")
    nd = sub.add_parser("node", help="operator evidence node: keeps hosted content on operator premises")
    nd.add_argument("action", choices=["serve", "verify"])
    nd.add_argument("--db", default=str(ROOT / "artifacts" / "riverside-health.node.db"))
    nd.add_argument("--org", default="riverside-health")
    nd.add_argument("--key", help="operator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    nd.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"),
                    help="control-plane key file (only its public half is used)")
    nd.add_argument("--operation", default="rdh-sepsis-alerts", help="verify: operation id")
    nd.add_argument("--port", type=int, default=8200)
    nd.add_argument("--host", default="127.0.0.1")
    rg = sub.add_parser("regulator", help="regulator client: verified live query, compliance and random audit")
    rg.add_argument("action", choices=["query", "compliance", "audit", "trace", "attest", "certificates",
                                       "verify-certificate"])
    rg.add_argument("--cp", default="http://127.0.0.1:8100", help="control-plane base URL")
    rg.add_argument("--org", default="health-regulator")
    rg.add_argument("--grant", default="grant-rdh-hoa-2026")
    rg.add_argument("--credentials", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    rg.add_argument("--key", help="regulator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    rg.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    rg.add_argument("--record-type", default="decision_receipt")
    rg.add_argument("--where", action="append", default=[], help="query: field=value filter (repeatable)")
    rg.add_argument("--limit", type=int, default=20)
    rg.add_argument("--record-id", help="trace: record to trace")
    rg.add_argument("--framework", help="compliance: one framework only")
    rg.add_argument("--sample-size", type=int, default=10)
    rg.add_argument("--nonce", help="audit: nonce (default: random)")
    rg.add_argument("--certificate-id", help="verify-certificate: certificate to verify")
    oc = sub.add_parser("operator", help="operator: platform certification (commit, preview, certify)")
    oc.add_argument("action", choices=["commit", "preview", "certify"])
    oc.add_argument("--cp", default="http://127.0.0.1:8100", help="control-plane base URL")
    oc.add_argument("--org", default="riverside-health")
    oc.add_argument("--operation", default="rdh-sepsis-alerts")
    oc.add_argument("--credentials", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    oc.add_argument("--key", help="operator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    oc.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    oc.add_argument("--latency-hours", type=int, default=24, help="commit: evidence sealed within this many hours")
    a = ap.parse_args(argv)
    data, models, reports, ledger_path = Path(a.data), Path(a.models), Path(a.reports), Path(a.ledger)

    if a.cmd == "build":
        from aiqf.pipeline import build_all

        if a.if_missing and ledger_path.exists() and any(models.glob("*/model_card.json")):
            print(f"estate already present ({ledger_path}); not rebuilding - the audit trail is preserved")
            return 0
        print(json.dumps(build_all(data, models, reports, ledger_path, n=a.rows), indent=2, default=str))
        print(f"dashboard: {reports / 'executive_dashboard.html'}")
        return 0
    if a.cmd == "generate":
        from aiqf.datagen import generate_all

        generate_all(data)
        return 0
    if a.cmd == "gate":
        failed = []
        for card in sorted(models.glob("*/model_card.json")):
            c = json.loads(card.read_text())
            g = c["release_gate"]
            print(f"{c['model_version']:<40} {'PASS' if g['passed'] else 'FAIL'}  "
                  + "  ".join(f"{k}={v['value']} ({v['rule']})" for k, v in g["checks"].items()))
            if not g["passed"]:
                failed.append(c["model_version"])
        if not list(models.glob("*/model_card.json")):
            print("no model cards found - run `aiqf build` first", file=sys.stderr)
            return 2
        return 1 if failed else 0
    if a.cmd == "quality":
        from aiqf.backend import from_env
        from aiqf.quality import results_frame, run_checks

        backend = from_env(data)
        res, _ = run_checks(backend, "adhoc")
        df = results_frame(res)
        if a.json:
            print(df.to_json(orient="records", date_format="iso", indent=2))
        else:
            cols = ["scenario", "dimension", "check_name", "failed_rows", "rows_checked", "status"]
            print(df[cols].to_string(index=False))
        return 0
    if a.cmd == "monitor-trino":
        from aiqf.monitoring import trino_health

        for name, df in trino_health().items():
            print(f"\n== {name}\n{df.to_string(index=False)}")
        return 0
    if a.cmd == "ingest-junit":
        import pandas as pd

        from aiqf.datagen import junit_to_frame, write_parquet

        df = junit_to_frame(a.xml, a.run_id)
        write_parquet(pd.DataFrame(df), data / "lake" / "test_results", f"{a.run_id}.parquet")
        print(f"ingested {len(df)} test results as {a.run_id}")
        return 0
    if a.cmd == "render-diagrams":
        from aiqf.diagrams import main as render

        for p in render():
            print(f"wrote {p}")
        return 0
    if a.cmd == "render-sql":
        from aiqf.infra import write_all

        for p in write_all(data):
            print(f"wrote {p}")
        return 0
    if a.cmd == "certify":
        from aiqf.governance.ledger import Ledger
        from aiqf.pipeline import step_certify

        ledger = Ledger(ledger_path)
        if a.revoke:
            from aiqf.control import certification

            if not (a.by and a.reason):
                print("--by and --reason are required with --revoke", file=sys.stderr)
                return 2
            rev = certification.revoke(a.revoke, a.by, a.reason)
            ledger.record(a.by, "risk_owner", "certificate.revoked", None, a.revoke, rev)
            print(f"revoked {a.revoke}: the gate refuses every decision by that model from now on")
            return 0
        cards = {p.parent.name: json.loads(p.read_text()) for p in sorted(models.glob("*/model_card.json"))}
        for key, doc in step_certify(cards, models, ledger).items():
            print(f"{key:<14} " + (f"certified {doc['certificate']['certificate_id']} until "
                                   f"{doc['certificate']['expires_at']}" if doc else "NOT certified (gate failed)"))
        ledger.close()
        return 0
    if a.cmd == "policy":
        from aiqf.control import policy_lock

        if a.action == "lock":
            if not a.by:
                print("--by <approver> is required: a policy lock is an approval", file=sys.stderr)
                return 2
            doc = policy_lock.write_lock(a.by)
            print(f"locked {', '.join(doc['files'])} as {doc['policy_sha256'][:16]} by {a.by}")
            return 0
        st = policy_lock.status()
        print(st["reason"])
        return 0 if st["ok"] else 1
    if a.cmd == "receipts":
        import os

        from aiqf.control import keyring as kr
        from aiqf.control.gate import replay
        from aiqf.control.receipts import ReceiptStore
        from aiqf.control.signing import Signer, load_public

        key = Path(os.getenv("AIQF_RECEIPT_KEY", ROOT / "secrets" / "receipts" / "receipts_ed25519.pem"))
        from aiqf.control import trust as trust_paths

        ring_path = Path(a.keyring) if a.keyring else trust_paths.keyring_path()
        if a.action == "rotate-key":
            old, new = kr.rotate(key, ring_path)
            print(f"rotated receipt key {old} -> {new}; {old} retired (public key kept in {ring_path} so its "
                  "receipts still verify; private key destroyed). Running services switch on their next receipt.")
            return 0
        if a.action == "revoke-key":
            if not (a.key_id and a.compromised_after and a.reason):
                print("--key-id, --compromised-after and --reason are required", file=sys.stderr)
                return 2
            kr.revoke(ring_path, a.key_id, a.compromised_after, a.reason)
            print(f"key {a.key_id} revoked from {a.compromised_after}: receipts it signed after that no longer verify")
            return 0
        signer = Signer.load(key) if key.exists() else Signer.generate()
        if a.public_key:
            trust = kr.Keyring.single(load_public(a.public_key))
        elif ring_path.exists():
            trust = kr.Keyring.load(ring_path)
        else:
            trust = kr.Keyring.single(signer.public)
        public = trust
        store = ReceiptStore(a.db, signer)
        if a.action == "export":
            if not a.out:
                print("--out is required", file=sys.stderr)
                return 2
            doc = json.loads(ring_path.read_text()) if ring_path.exists() and not a.public_key else {
                "format": kr.FORMAT, "keys": [{"key_id": k.key_id, "activated_at": k.activated_at,
                                               "public_pem": _pem(k.public), "retired_at": None,
                                               "compromised_after": None, "reason": None}
                                              for k in trust.keys.values()]}
            m = store.export(a.out, doc)
            print(f"exported {m['receipts']} receipts to {a.out} (head {m['head_hash'][:16]}...); verify with "
                  f"python scripts/verify_receipts.py {a.out}")
            return 0
        if a.action == "verify":
            res = store.verify_chain(public)
            print(json.dumps(res, indent=2))
            return 0 if res["valid"] else 1
        if a.action == "list":
            for r in store.list(50):
                print(f"{r['receipt_id']}  {r['ended_at']}  {r['action']:<16} {r['outcome']:<9} "
                      f"{r.get('scenario') or '-':<14} {r['operator']['actor']}")
            return 0
        if not a.receipt_id:
            print("receipt_id required", file=sys.stderr)
            return 2
        res = replay(store, a.receipt_id, models, public)
        print(json.dumps(res, indent=2))
        return 0 if res["replay_verified"] else 1
    if a.cmd == "init-secrets":
        from aiqf.bootstrap import init_secrets

        for p in init_secrets(ROOT, a.force):
            print(f"wrote {p.relative_to(ROOT)}")
        if a.force:
            print("rotated: recreate the stack with `docker compose down -v && docker compose up -d` "
                  "(PostgreSQL roles and the Trino keystore are initialised from these values)", file=sys.stderr)
        return 0
    if a.cmd == "backup":
        import os

        from aiqf import resilience
        from aiqf.control import trust as trust_paths
        from aiqf.control.signing import FileSigner

        key = Path(os.getenv("AIQF_RECEIPT_KEY", ROOT / "secrets" / "receipts" / "receipts_ed25519.pem"))
        ring = Path(a.trusted_keyring) if a.trusted_keyring else trust_paths.keyring_path()
        rdb = Path(a.receipts_db or os.getenv("AIQF_RECEIPTS_DB", models.parent / "receipts.db"))
        try:
            if a.action == "create":
                res = resilience.create(Path(a.out), ledger_path, rdb, models, FileSigner(key), ring)
                print(json.dumps({k: v for k, v in res.items() if k != "files"}, indent=2))
                return 0
            if not a.path:
                print("the backup directory is required", file=sys.stderr)
                return 2
            if a.action == "verify":
                res = resilience.check(Path(a.path), resilience.load_anchor(ring))
                print(json.dumps(res, indent=2))
                return 0 if res["valid"] else 1
            if not a.by:
                print("--by is required for restore", file=sys.stderr)
                return 2
            res = resilience.restore(Path(a.path), ledger_path, rdb, models, FileSigner(key), a.by, ring)
            print(json.dumps(res, indent=2, default=str))
            return 0 if res["valid"] else 1
        except resilience.TrustAnchorMissing as e:
            print(f"fail closed: {e}", file=sys.stderr)
            return 2
    if a.cmd == "keys":
        from aiqf.scenarios import policies
        from aiqf.security import create_key

        path = Path(a.file)
        if a.action == "list":
            for e in json.loads(path.read_text()) if path.exists() else []:
                state = "REVOKED" if e.get("revoked") else f"expires={e.get('expires', '-')}"
                print(f"{e['key_id']:<28} {e['role']:<11} {e['actor']:<24} {state}")
            return 0
        if a.action == "revoke":
            from aiqf.security import revoke_key

            if not (a.key_id and a.by and a.reason):
                print("--key-id, --by and --reason are required", file=sys.stderr)
                return 2
            revoke_key(path, a.key_id, a.by, a.reason)
            print(f"revoked {a.key_id}; running services refuse it on their next request (including in-flight ones)")
            return 0
        if not (a.actor and a.role):
            print("--actor and --role are required", file=sys.stderr)
            return 2
        key, entry = create_key(path, a.actor, a.role, set(policies()["access"]), a.expires)
        print(f"created {entry['key_id']} for {a.actor} ({a.role}). Store this key now; it is not saved anywhere:")
        print(key)
        return 0
    if a.cmd == "cp":
        return _controlplane(a)
    if a.cmd == "node":
        return _node(a)
    if a.cmd == "regulator":
        return _regulator(a)
    if a.cmd == "operator":
        return _operator(a)
    if a.cmd == "serve":
        import os

        import uvicorn

        if os.getenv("AIQF_AUTH_MODE") == "demo" and a.host not in ("127.0.0.1", "localhost", "::1"):
            print("refusing to serve demo credentials (publicly known keys) on a non-loopback address "
                  f"'{a.host}'; use AIQF_AUTH_MODE=keys", file=sys.stderr)
            return 2

        uvicorn.run("aiqf.api.app:create_app", factory=True, host=a.host, port=a.port)
        return 0
    return 1


def _controlplane(a) -> int:
    import os

    from aiqf.control.signing import FileSigner, Signer
    from aiqf.controlplane.service import CONTROL_PLANE_ORG, ControlPlane

    key = Path(a.key)
    if a.action == "init":
        Signer.load(key, create=True)
        cp = ControlPlane(a.db, FileSigner(key))
        api_key, entry = cp.issue_credential(None, CONTROL_PLANE_ORG, "cp_admin", "cp.admin")
        print(json.dumps(entry | {"api_key": api_key, "note": "shown once; only its hash is stored"}, indent=2))
        print(f"control-plane key id {cp.signer.key_id}; database {a.db}")
        return 0
    if not key.exists():
        print(f"no control-plane key at {key}: run `aiqf cp init` first", file=sys.stderr)
        return 2
    if a.action == "demo":
        from aiqf.controlplane.demo import seed, write_credentials

        if Path(a.db).exists():
            print(f"{a.db} already exists; the demo seeds a fresh control plane (pass --db elsewhere)", file=sys.stderr)
            return 2
        node_db = str(Path(a.db).with_name("riverside-health.node.db"))
        if Path(node_db).exists():
            print(f"{node_db} already exists; remove it or pass --db elsewhere", file=sys.stderr)
            return 2
        res = seed(ControlPlane(a.db, FileSigner(key)), receipts_db=a.receipts_db, node_db=node_db,
                   node_endpoint=f"http://127.0.0.1:{a.node_port}")
        path = write_credentials(res, Path(a.out))
        print(f"demo estate seeded in {a.db}: operations {res['operations']}, grants {res['grants']}")
        print(f"riverside-health keeps its content in its own evidence node: {node_db} "
              f"(the control plane holds seals only)")
        if res.get("platform_sync"):
            print(f"bridged governed-API receipts: {res['platform_sync']}")
        print(f"credentials (plaintext, shown once) and operator keys: {path}  (mode 600)")
        for op, cid in res["certificates"].items():
            print(f"certificate {cid} issued for {op}: GET /v1/public/certificates/{cid}")
        print(f"next: aiqf cp serve --db {a.db}   then open http://127.0.0.1:{a.port}/console")
        print(f"      aiqf node serve --db {node_db} --port {a.node_port}   (operator premises)")
        print("      aiqf regulator audit   (health regulator: unannounced audit of the hosted operation)")
        return 0
    if a.action == "credential":
        if not (a.org and a.role and a.actor):
            print("credential needs --org, --role and --actor", file=sys.stderr)
            return 2
        api_key, entry = ControlPlane(a.db, FileSigner(key)).issue_credential(None, a.org, a.role, a.actor)
        print(json.dumps(entry | {"api_key": api_key}, indent=2))
        return 0
    if a.action == "probe":
        from aiqf.controlplane import certification

        out = certification.probe_all(ControlPlane(a.db, FileSigner(key)))
        print(json.dumps(out, indent=2))
        return 0 if all(r["outcome"] == "ok" for r in out) else 1
    import uvicorn

    os.environ["AIQF_CP_DB"], os.environ["AIQF_CP_KEY"] = a.db, str(key)
    os.environ["AIQF_CP_PROBE_SECONDS"] = str(a.probe_seconds)
    uvicorn.run("aiqf.controlplane.api:create_controlplane_app", factory=True, host=a.host, port=a.port)
    return 0


def _demo_key(arg: str | None, org: str) -> Path:
    return Path(arg) if arg else ROOT / "secrets" / "controlplane" / "participant_keys" / f"{org}_ed25519.pem"


def _node(a) -> int:
    from aiqf.control.signing import FileSigner, Signer
    from aiqf.controlplane.node import EvidenceNode, create_node_app

    key, cp_key = _demo_key(a.key, a.org), Path(a.cp_key)
    for f in (key, cp_key):
        if not f.exists():
            print(f"missing key file {f} (run `aiqf cp init` and `aiqf cp demo` first)", file=sys.stderr)
            return 2
    node = EvidenceNode(a.db, a.org, FileSigner(key), Signer.load(cp_key).public)
    if a.action == "verify":
        out = node.verify_local(a.operation)
        print(json.dumps(out, indent=2))
        return 0 if out.get("valid") else 1
    import uvicorn

    uvicorn.run(create_node_app(node), host=a.host, port=a.port)
    return 0


def _regulator(a) -> int:
    import secrets

    from aiqf.control.signing import FileSigner, Signer
    from aiqf.controlplane.connector import HttpTransport
    from aiqf.controlplane.regulator import RegulatorClient

    creds = json.loads(Path(a.credentials).read_text())["credentials"]
    if a.org not in creds:
        print(f"no credential for {a.org} in {a.credentials}", file=sys.stderr)
        return 2
    client = RegulatorClient(HttpTransport(a.cp), creds[a.org]["api_key"], FileSigner(_demo_key(a.key, a.org)),
                             Signer.load(Path(a.cp_key)).public)
    if a.action == "query":
        where = {}
        for w in a.where:
            k, _, v = w.partition("=")
            where[k] = json.loads(v) if v in ("true", "false", "null") or v.lstrip("-").isdigit() else v
        out = client.query(a.grant, record_types=[a.record_type], where=where or None, limit=a.limit)
    elif a.action == "trace":
        if not a.record_id:
            print("trace needs --record-id", file=sys.stderr)
            return 2
        out = client.trace(a.grant, a.record_id)
    elif a.action == "compliance":
        out = client.compliance(a.grant, a.framework)
    elif a.action == "attest":
        out = client.attest_compliance(a.grant)
        out["assessment"] = {"summary": out["assessment"]["summary"], "not_met": [
            r["id"] for r in out["assessment"]["requirements"] if r["status"] != "met"]}
    elif a.action == "certificates":
        out = client.certificates()
    elif a.action == "verify-certificate":
        if not a.certificate_id:
            print("verify-certificate needs --certificate-id", file=sys.stderr)
            return 2
        out = client.verify_certificate(a.certificate_id)
        print(json.dumps(out, indent=2, default=str))
        return 0 if out["valid"] and out["status"] == "active" else (1 if not out["valid"] else 3)
    else:
        out = client.audit(a.grant, a.nonce or secrets.token_hex(8), a.sample_size, a.record_type)
    print(json.dumps(out, indent=2, default=str))
    return 0


def _operator(a) -> int:
    from aiqf.control.signing import FileSigner, Signer
    from aiqf.controlplane.connector import ConnectorError, HttpTransport, OperatorConnector

    creds = json.loads(Path(a.credentials).read_text())["credentials"]
    if a.org not in creds:
        print(f"no credential for {a.org} in {a.credentials}", file=sys.stderr)
        return 2
    c = OperatorConnector(HttpTransport(a.cp), creds[a.org]["api_key"], a.org, FileSigner(_demo_key(a.key, a.org)),
                          Signer.load(Path(a.cp_key)).public)
    try:
        if a.action == "commit":
            out = c.commit_to_access(a.operation, evidence_latency_hours=a.latency_hours)
        elif a.action == "preview":
            out = c.certification_preview(a.operation)
        else:
            out = c.request_certificate(a.operation)
    except ConnectorError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
