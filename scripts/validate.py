"""Offline checks for this controlled template; not a complete GitHub schema or security scanner."""
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit, unquote
import xml.etree.ElementTree as ET

REQUIRED = ('README.md','profile/README.md','profile/assets/banner.svg','profile/assets/logo.svg','profile/assets/engineering.svg','profile/assets/governance.svg','CONTRIBUTING.md','CODE_OF_CONDUCT.md','SECURITY.md','SUPPORT.md','.github/PULL_REQUEST_TEMPLATE.md','.github/ISSUE_TEMPLATE/bug_report.yml','.github/ISSUE_TEMPLATE/feature_request.yml','.github/ISSUE_TEMPLATE/config.yml','.github/workflows/validate.yml')
LINK = re.compile(r'\[[^\]\n]*\]\(([^\s)]+)\)')
SECRET = re.compile(r'gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')

def validate(root):
    root = Path(root).resolve()
    errors = []
    for rel in REQUIRED:
        if not (root/rel).is_file(): errors.append('Missing: '+rel)
    for p in sorted(root.rglob('*')):
        rel = p.relative_to(root)
        if any(x in {'.git','__pycache__','.venv'} for x in rel.parts): continue
        if p.is_symlink(): errors.append(f'Symlink: {rel}'); continue
        if not p.is_file(): continue
        if p.name == '.env' or p.name.startswith('.env.'): errors.append(f'Environment file: {rel}')
        if p.suffix not in {'.md','.svg','.yml','.yaml'}: continue
        try: s = p.read_text(encoding='utf-8')
        except UnicodeError: errors.append(f'Invalid UTF-8: {rel}'); continue
        if SECRET.search(s): errors.append(f'Possible secret: {rel}')
        if p.suffix == '.md':
            for target in LINK.findall(s):
                u = urlsplit(target)
                if u.scheme:
                    if u.scheme != 'https': errors.append(f'Non-HTTPS link: {rel}: {target}')
                    continue
                if u.netloc: errors.append(f'Protocol-relative link: {rel}: {target}'); continue
                if not u.path: continue
                dest = (p.parent/unquote(u.path)).resolve()
                if not dest.is_relative_to(root) or not dest.exists(): errors.append(f'Broken/escaping link: {rel}: {target}')
        elif p.suffix == '.svg':
            try:
                node = ET.fromstring(s)
                if node.tag != '{http://www.w3.org/2000/svg}svg': errors.append(f'Not SVG: {rel}')
                if not node.get('viewBox'): errors.append(f'Missing viewBox: {rel}')
                for e in node.iter():
                    if e.tag.split('}')[-1] in {'script','foreignObject','image'}: errors.append(f'Unsupported SVG element: {rel}')
                    for k,v in e.attrib.items():
                        if k.split('}')[-1].lower().startswith('on') or (k.split('}')[-1]=='href' and not v.startswith('#')): errors.append(f'Unsafe SVG attribute: {rel}')
                if '<!DOCTYPE' in s.upper() or '<!ENTITY' in s.upper(): errors.append(f'Unsafe XML declaration: {rel}')
            except ET.ParseError: errors.append(f'Invalid SVG XML: {rel}')
        else:
            try: data = json.loads(s)
            except ValueError: errors.append(f'Expected JSON-compatible YAML: {rel}'); continue
            if not isinstance(data,dict): errors.append(f'Expected mapping: {rel}'); continue
            if p.parent.name=='ISSUE_TEMPLATE' and p.name!='config.yml':
                if not all(data.get(k) for k in ('name','description','body')): errors.append(f'Incomplete issue form: {rel}'); continue
                ids=[x.get('id') for x in data['body'] if x.get('type')!='markdown']
                if None in ids or len(ids)!=len(set(ids)): errors.append(f'Invalid form IDs: {rel}')
            if p.parent.name=='workflows':
                if data.get('permissions')!={'contents':'read'} or set(data.get('on',{}))-{'push','pull_request','workflow_dispatch'}: errors.append(f'Unexpected workflow permission/event: {rel}')
                for job in data.get('jobs',{}).values():
                    if 'permissions' in job: errors.append(f'Job permissions override: {rel}')
                    for step in job.get('steps',[]):
                        if 'uses' in step and not re.fullmatch(r'[\w.-]+/[\w.-]+@[a-f0-9]{40}',step['uses']): errors.append(f'Unpinned action: {rel}')
                        if step.get('uses','').startswith('actions/checkout@') and step.get('with',{}).get('persist-credentials') is not False: errors.append(f'Checkout credentials persisted: {rel}')
    return errors

if __name__ == '__main__':
    errors=validate(Path(__file__).resolve().parents[1])
    if errors: print('\n'.join(errors),file=sys.stderr); sys.exit(1)
    print('PASS: required files, local Markdown links, SVG XML, JSON-compatible YAML, basic workflow policy and limited secret patterns.')
