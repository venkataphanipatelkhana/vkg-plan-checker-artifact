"""Run from the project folder; capture actual output and exit codes."""
import platform
import sqlite3
import subprocess
import sys
from pathlib import Path

reports=Path('reports'); reports.mkdir(exist_ok=True)
metadata=f'OS: {platform.platform()}\nPython: {sys.version}\nSQLite: {sqlite3.sqlite_version}\nDependencies: Python standard library only\n'
(reports/'environment.txt').write_text(metadata)
failed=False
for args,name in [(['-m','unittest','discover','-s','tests','-v'],'test-results.txt'),
                  (['-m','vkg_coverage.demo'],'demo-results.txt')]:
    command=[sys.executable]+args
    result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    (reports/name).write_text(metadata+'Command: '+repr(command)+'\n'+result.stdout+f'\nExit code: {result.returncode}\n')
    print(name, 'exit code', result.returncode)
    failed |= result.returncode != 0
sys.exit(int(failed))
