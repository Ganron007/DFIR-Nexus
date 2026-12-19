"""R0'' completion audit: each WO's acceptance, against the current state."""
import json
import runpy
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, 'src')
sys.path.insert(0, 'devtools/knowledge')
from acceptance_contracts import procedure_step_ok  # noqa: E402
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

REPO = Path('.')
ok = True


def check(label, cond, detail=''):
    global ok
    ok = ok and bool(cond)
    print(f"  {'OK ' if cond else 'BAD'} {label}" + (f"  {detail}" if detail else ''))


print('=== KR2c item 3: the field-population matrix ===')
fp = json.loads((REPO / 'devtools/knowledge/field-population.json').read_text(encoding='utf-8'))
check('matrix exists', bool(fp.get('rows') is not None), f"{len(fp.get('rows') or [])} rows")
check('every row carries a cause', all(r.get('cause') for r in fp['rows'] if r['status'] == 'cannot_match'))
check('families measured', len(fp.get('family_docs') or []) >= 25, f"{len(fp.get('family_docs') or [])}")

print()
print('=== KR2c item 4: the 8 defects, and procedures ===')
import yaml

K = REPO / 'src/nexus/data/knowledge/skills'
STEPS = {
    'execution_chain': 'email_phishing',
    'asset_and_zone_inventory': 'ics_ot_forensics',
    'byte_asymmetry': 'network_session_analysis',
    'process_memory_check': 'linux_compromise',
    'plc_hmi_evidence': 'ics_ot_forensics',
    'capa_capabilities': 'malware_analysis_triage',
    'sam_reg_export': 'credential_access_sam_ntds',
    'persistence_mechanisms': 'linux_compromise',
}
for step, fname in STEPS.items():
    d = yaml.safe_load((K / f'{fname}.yaml').read_text(encoding='utf-8')) or {}
    s = next((x for x in d.get('steps') or [] if x.get('name') == step), None)
    if s is None:
        check(f'{step} present', False)
        continue
    blob = json.dumps(s.get('es_source') or s.get('es') or {})
    checks = []
    if step == 'execution_chain':
        # Current live schema: `search:` is authored methodology; `es_source:`
        # is the compiled typed source filter. The interpreters are the child
        # process and the launchers are the parent process.
        search = s.get('search') if isinstance(s.get('search'), dict) else {}
        search_blob = json.dumps(search)
        checks.append(('has es_source and search', bool(s.get('es_source')) and bool(search)))
        checks.append(('interpreters are child executables',
                       'ecs.process.executable' in search_blob
                       and any(name in search_blob for name in ('powershell.exe', 'rundll32.exe', 'mshta.exe'))))
        checks.append(('launchers are parent executables',
                       'ecs.process.parent.executable' in search_blob
                       or 'ecs.winlog.event_data.ParentProcessName' in search_blob))
        checks.append(('explorer.exe present', 'explorer.exe' in search_blob.lower()))
        checks.append(('interpreters are NOT asserted as parents',
                       'fields.parent_process' not in blob
                       and 'ecs.process.parent.executable' not in json.dumps(s.get('es_source') or {})))
        checks.append(('launchers not in an IP column', 'dest_ip' not in blob))
    elif step == 'asset_and_zone_inventory':
        checks.append(('no dest_ip', 'dest_ip' not in blob))
    elif step == 'byte_asymmetry':
        checks.append(('no source_ip', 'source_ip' not in blob))
        checks.append(('no imploded ip column', 'dest_ip' not in blob))
    elif step == 'process_memory_check':
        checks.append(('no process_name for plugin names', 'fields.process_name' not in blob))
    elif step == 'plc_hmi_evidence':
        checks.append(('no host', '"fields.host' not in blob))
    elif step == 'capa_capabilities':
        checks.append(('no <rule> placeholder', '<rule>' not in blob))
    elif step == 'sam_reg_export':
        search = s.get('search') if isinstance(s.get('search'), dict) else {}
        search_blob = json.dumps(search)
        checks.append(('has es_source and search', bool(s.get('es_source')) and bool(search)))
        checks.append(('the hive is in the search term',
                       any(hive in search_blob.lower() for hive in ('\\\\sam', '\\\\system', '\\\\security'))))
        checks.append(('the hive is not in the typed source filter',
                       not any(hive in blob.lower() for hive in ('\\\\sam', '\\\\system', '\\\\security'))))
        checks.append(('reg.exe and save are required',
                       'reg.exe' in search_blob.lower() and 'save' in search_blob.lower()))
    elif step == 'persistence_mechanisms':
        search = s.get('search') if isinstance(s.get('search'), dict) else {}
        search_blob = json.dumps(search)
        checks.append(('has es_source and search', bool(s.get('es_source')) and bool(search)))
        checks.append(('persistence terms are command-line searches',
                       'ecs.process.command_line' in search_blob
                       and any(term in search_blob for term in ('crontab', 'authorized_keys', 'systemd', '.timer'))))
        checks.append(('ExecStart is not asserted as a file path', 'fields.file_path' not in search_blob))
        checks.append(('ExecStart is not a bare text wildcard', 'text.wc' not in search_blob))
    for name, good in checks:
        check(f'{step}: {name}', good)

print()
print('=== the 4 procedure steps ===')
PROCS = {'hash_on_acquire', 'triage_first', 'encryption_check', 'backward_analysis'}
for p in sorted(K.glob('*.yaml')):
    d = yaml.safe_load(p.read_text(encoding='utf-8')) or {}
    for s in d.get('steps') or []:
        if isinstance(s, dict) and s.get('name') in PROCS:
            check(f"{s['name']}: kind=procedure, no search/es/es_source, has reason",
                  procedure_step_ok(s))

print()
print('=== WO-R0F item 4: the removed Sigma pack contract ===')
# Run the repository's own removal contract so this audit cannot drift from it.
sigma_contract = runpy.run_path(str(REPO / 'tests/test_sigma_pack_removed.py'))
for name in ('test_the_loader_returns_the_hand_pack_only',
             'test_the_sigma_pack_and_its_generators_are_deleted',
             'test_no_shipped_file_references_the_sigma_pack'):
    try:
        sigma_contract[name]()
    except AssertionError as exc:
        check(name, False, str(exc))
    else:
        check(name, True)

print()
print('=== the converters agree with the files ===')
for tool, label in (('devtools/knowledge/compile_skills.py', 'skills and analytics'),):
    r = subprocess.run([sys.executable, tool, '--check'], capture_output=True, text=True)
    check(f'{label} --check', r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()[-90:])

print()
print('=== KL2e: the reviewer probes ===')
from nexus.knowledge.skills import skills_for

for fam, want in (('cloudtrail', 'cloud_identity_forensics'),
                  ('zeek', 'network_session_analysis'),
                  ('vol', 'memory_process_analysis'),
                  ('amcache', 'execution_anomaly')):
    got = {str(s.get('skill')) for s in skills_for({fam})}
    check(f'{fam}-only -> {want}', want in got, str(sorted(got)))
for fam in ('evtx', 'security', 'sysmon', 'hayabusa', 'chainsaw'):
    got = {str(s.get('skill')) for s in skills_for({fam})}
    check(f'{fam}-only has no noise', not (got & {'mobile_forensics', 'usb_device_intrusion', 'email_phishing'}), str(sorted(got)))
cov = json.loads((REPO / 'devtools/knowledge/family-coverage.json').read_text(encoding='utf-8'))
check('coverage is a selection test', bool(cov.get('importer_families')))
check('every no-skill family has a reason',
      all(r.get('reason') for r in cov['importer_families'] if r['status'] == 'no_skill'))

print()
print('  ALL ACCEPTANCE CHECKS PASS:', ok)
