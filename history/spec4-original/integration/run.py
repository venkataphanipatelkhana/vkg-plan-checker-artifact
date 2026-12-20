"""Build, run, report and clean up the dedicated integration Compose project."""
import os
from pathlib import Path
import subprocess
import sys
import time

os.chdir(Path(__file__).resolve().parents[1])
report=Path('reports/integration-test-results.txt')
lines=[]

def run(cmd):
    print('Running:', ' '.join(cmd),flush=True)
    result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    lines.extend(['Command: '+repr(cmd),result.stdout,'Exit code: '+str(result.returncode)])
    report.write_text('\n'.join(lines))
    return result.returncode

if run(['docker','info']) or run(['docker','compose','version']):
    lines.append('BLOCKED: working Docker Engine and Compose v2 required; live tests NOT RUN.')
    report.write_text('\n'.join(lines)); sys.exit(2)
if run([sys.executable,'integration/setup.py']): sys.exit(1)
compose=['docker','compose','--env-file','integration/local.env','--profile','integration']
code=1
try:
    if run(compose+['config','--quiet']): sys.exit(1)
    if run(compose+['run','--rm','--no-deps','envoy','--mode','validate','-c','/etc/envoy/envoy.yaml']): sys.exit(1)
    if run(compose+['up','--build','-d','--wait']): sys.exit(1)
    # Ontop lazy initialization may need longer than Compose's startup checks.
    sys.path.insert(0,str(Path.cwd()))
    from integration.test_live import request
    for attempt in range(90):
        try:
            if request()[0]==200: break
        except OSError: pass
        time.sleep(2)
    else:
        lines.append('FAILED: endpoint not ready after bounded polling'); sys.exit(1)
    code=run([sys.executable,'-m','unittest','integration.test_live','-v'])
finally:
    run(compose+['logs','--no-color'])
    run(compose+['down','--volumes','--remove-orphans'])
    report.write_text('\n'.join(lines))
sys.exit(code)
