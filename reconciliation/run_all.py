"""Complete reproducible local evidence command; does not install dependencies."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile


def main():
    root=Path(__file__).resolve().parents[1];os.chdir(root)
    out=root/'reports/reconciliation';out.mkdir(parents=True,exist_ok=True)
    # Retain previous evidence before any current-run artifact is replaced.
    prior=out/'manifest.json'
    if prior.exists():
        stamp=json.loads(prior.read_text())['timestamp'].replace(':','-')
        archive=root/'history/reconciliation-runs'/(stamp+'.zip')
        archive.parent.mkdir(parents=True,exist_ok=True)
        if not archive.exists():
            with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
                for folder in (out,root/'vkg_coverage',root/'reconciliation'):
                    for f in sorted(folder.rglob('*')):
                        if f.is_file() and '__pycache__' not in f.parts:z.write(f,f.relative_to(root))
    commands=[]
    def run(cmd,name,cwd=root):
        r=subprocess.run(cmd,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        (out/(name+'-stdout.txt')).write_text(r.stdout);(out/(name+'-stderr.txt')).write_text(r.stderr)
        commands.append({'command':cmd,'cwd':str(cwd),'exit_code':r.returncode,'stdout':name+'-stdout.txt','stderr':name+'-stderr.txt'})
        print(name,'exit',r.returncode,flush=True);return r
    primary=run([sys.executable,'-m','reconciliation.audit'],'primary')
    run([sys.executable,'-m','vkg_coverage.demo'],'fixed-demo')
    local=run([sys.executable,'-m','unittest','integration.test_security','-v'],'local-integration-units')
    history=root/'history/spec4-original'
    preservation={}
    # Re-run preserved source in a temporary checkout; never overwrite archived evidence.
    with tempfile.TemporaryDirectory(prefix='vkg-baseline-') as temp:
        work=Path(temp)
        for name in ('vkg_coverage','tests','generated'):
            shutil.copytree(history/name,work/name,ignore=shutil.ignore_patterns('__pycache__'))
        (work/'reports').mkdir()
        legacy=run([sys.executable,'-m','unittest','discover','-s','tests','-v'],'legacy-units',work)
        baseline=run([sys.executable,'-m','generated.run'],'historical-generated',work)
        run([sys.executable,'-m','vkg_coverage.demo'],'legacy-demo',work)
        target=out/'historical-rerun';target.mkdir(exist_ok=True)
        shutil.copytree(work/'reports',target,dirs_exist_ok=True)
        original=history/'preserved-reports/generated/cases.jsonl'
        new=work/'reports/generated/cases.jsonl'
        def signatures(path):
            return {r['case_id']:(r['seed'],r['problems']) for r in map(json.loads,path.read_text().splitlines())}
        preservation={'original_cases':len(signatures(original)),'rerun_cases':len(signatures(new)),
            'same_case_seed_failure_signatures':signatures(original)==signatures(new)}
    docker=run(['docker','info'],'docker-readiness')
    compose=run(['docker','compose','version'],'compose-readiness')
    summary=json.loads((out/'summary.json').read_text())
    (out/'manifest.json').write_text(json.dumps({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'commands':commands,'primary_gate':summary['gate'],'historical_preservation':preservation,
        'integration':{'docker_runtime':'READY' if docker.returncode==0 else 'BLOCKED','compose_v2_identified':bool(re.search(r'Docker Compose version v?2\.',compose.stdout)), 'service_stack':'NOT_RUN',
            'context_propagation_live':'NOT_RUN','engine_query_live':'NOT_RUN','engine_provenance':'UNIMPLEMENTED',
            'engine_plan_inspection':'UNIMPLEMENTED','semantic_adapter':'UNIMPLEMENTED'},
        'git_revision':'UNAVAILABLE: not a git repository','working_tree':'UNAVAILABLE: content-addressed isolated project',
        'artifact_sha256':{str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(out.rglob('*')) if f.is_file() and f.name!='manifest.json'},
        'dependencies_installed':False},indent=2))
    from reconciliation.report import generate
    generate(root)
    manifest_path=out/'manifest.json'
    final_manifest=json.loads(manifest_path.read_text())
    records=[json.loads(line) for line in (out/'cases.jsonl').read_text().splitlines()]
    assert len(records)==summary['cases']
    assert len({r['case_id'] for r in records})==len(records)
    assert sum(not r['passed'] for r in records)==summary['unique_failed_cases']
    for suite,counts in summary['suites'].items():
        group=[r for r in records if r['suite']==suite]
        assert len(group)==counts['cases']
        assert sum(r['passed'] for r in group)==counts['passed']
    for metric,total in summary['metrics'].items():
        assert sum(r['metrics'][metric] for r in records)==total
    index={'task_sha256':hashlib.sha256((root/'docs/reconciliation_task.txt').read_bytes()).hexdigest(),
        'current_report':'reports/reconciliation/REPORT.md','current_gate':summary['gate'],
        'current_cases':summary['cases'],'current_failed_cases':summary['unique_failed_cases'],
        'documentation_sha256':{str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted((root/'docs').iterdir()) if f.is_file()},
        'verification':'Unique case IDs and suite/metric accounting verified by the runner. Original failure-signature preservation is recorded in manifest.json.'}
    (out/'evidence-index.json').write_text(json.dumps(index,indent=2))
    final_manifest['root_source_sha256']={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ('compose.yaml','run_checks.py')}
    final_manifest['artifact_sha256']={str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(out.rglob('*')) if f.is_file() and f.name!='manifest.json'}
    manifest_path.write_text(json.dumps(final_manifest,indent=2))
    failure=primary.returncode!=0 or local.returncode!=0 or legacy.returncode!=0 or not preservation['same_case_seed_failure_signatures']
    return int(failure)

if __name__=='__main__':sys.exit(main())
