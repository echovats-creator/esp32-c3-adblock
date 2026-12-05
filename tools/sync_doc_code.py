"""Keep the code appendix of 架構與測試紀錄.md identical to the files it shows.

The appendix holds the full text of the code that runs in the cloud (GitHub workflows, the list
builder, the Google Apps Script). Each copy sits between two markers:

    <!-- code: tools/gas_dispatch.gs -->
    ...generated, do not edit by hand...
    <!-- /code -->

usage:
    python tools/sync_doc_code.py           rewrite every block from the current files
    python tools/sync_doc_code.py --check   exit 1 if any block is out of date (build.yml runs this)
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOC = ROOT / '架構與測試紀錄.md'
LANG = {'.yml': 'yaml', '.py': 'python', '.gs': 'javascript', '.js': 'javascript', '.ps1': 'powershell'}
BLOCK = re.compile(r'<!-- code: (?P<path>\S+) -->\n.*?<!-- /code -->', re.S)


def render(path):
    text = (ROOT / path).read_text(encoding='utf-8')
    if not text.endswith('\n'):
        text += '\n'
    lines = text.count('\n')
    lang = LANG.get(pathlib.Path(path).suffix, '')
    return (f'<!-- code: {path} -->\n<details>\n<summary><code>{path}</code>（{lines} 行，點開看全文）</summary>\n\n'
            f'````{lang}\n{text}````\n\n</details>\n<!-- /code -->')


def main():
    doc = DOC.read_text(encoding='utf-8')
    paths = [m.group('path') for m in BLOCK.finditer(doc)]
    missing = [p for p in paths if not (ROOT / p).is_file()]
    if missing:
        sys.exit('附錄提到的檔案不存在：' + '、'.join(missing))
    new = BLOCK.sub(lambda m: render(m.group('path')), doc)
    if '--check' in sys.argv:
        if new != doc:
            sys.exit('架構與測試紀錄.md 附錄的程式碼跟實際檔案不一樣：執行 python tools/sync_doc_code.py 後一起提交')
        print(f'ok: {len(paths)} code blocks match the files')
        return
    if new != doc:
        with open(DOC, 'w', encoding='utf-8', newline='\n') as f:
            f.write(new)
    print(f'{len(paths)} code blocks {"updated" if new != doc else "already up to date"}')


if __name__ == '__main__':
    main()
