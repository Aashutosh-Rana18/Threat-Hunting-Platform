from lab import *


def run(case, pattern):
    cmd=["docker","run","--rm","--network","none","-v",str(ROOT/"backend")+":/app:ro","--entrypoint","python",
         "sentinelhunt-demo-backend","-m","pytest","-p","no:cacheprovider","tests/test_api_integration.py","-k",pattern,"-q","--tb=short"]
    completed=subprocess.run(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    status=completed.stdout.splitlines()[-1]
    if completed.returncode or "passed" not in status:
        raise AssertionError(case)
    result(case,tests=pattern,outcome=status)
