from desktop import *

sizes=[]
with dashboard() as page:
    for width,height in ((390,844),(1366,768)):
        page.set_viewport_size({"width":width,"height":height})
        page.goto(web+"/investigations")
        page.wait_for_selector("td a")
        page.get_by_label("Severity").select_option("HIGH")
        page.wait_for_timeout(500)
        page.locator("td a").first.click()
        page.get_by_text("Evidence and process lineage").wait_for(timeout=10000)
        page.locator("details").first.locator("summary").click()
        page.get_by_label("Closure verdict").scroll_into_view_if_needed()
        rows=page.evaluate("""() => Array.from(document.querySelectorAll('body, main')).map(e=>[e.clientWidth,e.scrollWidth])""")
        sizes.append({"width":width,"height":height,"document_and_main":rows})
result("U06",sizes=sizes)
assert all(a>=b for size in sizes for a,b in size["document_and_main"])
