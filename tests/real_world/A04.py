from desktop import *

def wait(offline):
    for _ in range(65):
        try:
            if (call("GET","/analytics/flows")["status"]=="ML offline")==offline:
                return
        except requests.RequestException:
            pass
        time.sleep(1)
    raise TimeoutError("Unexpected model state")

try:
    compose("-f","compose.offline.yml","up","--no-build","-d","--wait","backend","worker")
    wait(True)
    with dashboard() as page, enrolled() as (cred,alias), ExitStack() as stack:
        page.goto(web+"/analytics")
        page.get_by_text("Flow risk / ML offline",exact=True).wait_for(timeout=10000)
        page.goto(web+"/investigations")
        page.wait_for_selector("td a")
        agent=monitor(cred,alias)
        stack.callback(stop,agent)
        time.sleep(4)
        start=time.monotonic()
        find(page,pseudonym(alias),"A04-rule",start,[process(stack,"D01")])
finally:
    compose("up","--no-build","-d","--wait","backend","worker")
    wait(False)
result("A04",dashboard="Flow risk / ML offline",rule="A04-rule.json",restored=True)
