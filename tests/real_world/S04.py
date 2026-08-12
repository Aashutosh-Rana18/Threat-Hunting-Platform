from desktop import *
from io import BytesIO
from pypdf import PdfReader

with dashboard() as page:
    name="thap-test-"+uuid.uuid4().hex[:12]
    literal="<script type='text/plain'>"+name+"</script> SELECT 'sample'"
    value=dict(source_type="manual",event_type="service",event_action="service_installed",
               host_name=name,process_name=literal,source_event_id=name)
    assert call("POST","/events/ingest",json=value)["accepted"]
    row=page.locator("td a").filter(has_text=pseudonym(name)).first
    row.wait_for(timeout=15000)
    lead=row.get_attribute("href").split("/")[-1]
    call("POST","/leads/"+lead+"/notes",params={"note":literal})
    row.click()
    page.locator("details summary").first.click(timeout=9000)
    stored=call("GET","/leads/"+lead+"/replay")["steps"][0]
    assert stored["process"]==literal
    assert literal in page.locator("body").inner_text()
    assert page.locator("script").filter(has_text=name).count()==0
    response=requests.get(api+"/leads/"+lead+"/report",headers=auth,timeout=6)
    pdf=PdfReader(BytesIO(response.content))
    content=" ".join(p.extract_text() for p in pdf.pages)
    assert "<script" in content and name in content and "SELECT" in content
    result("S04",alert=lead,source_ids=[name],ui_text=True,pdf_text=True,literal_stored=(stored["process"]==literal))
