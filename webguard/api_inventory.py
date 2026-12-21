"""Passive API and form inventory extracted from pages already crawled."""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

class InventoryParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self.links, self.inputs = [], [], []
        self._form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"method": a.get("method","GET").upper(), "action": a.get("action",""), "fields":[]}
            self.forms.append(self._form)
        elif tag in ("input","textarea","select"):
            item = {"tag":tag,"name":a.get("name"),"type":a.get("type","text")}
            self.inputs.append(item)
            if self._form is not None:
                self._form["fields"].append(item)
        elif tag in ("a","script") and a.get("href") or tag == "script" and a.get("src"):
            self.links.append(a.get("href") or a.get("src"))

def summarize_page(url, html):
    p = InventoryParser()
    p.feed(html)
    return {
        "url":url,
        "forms":[{"method":f["method"],"action":urljoin(url,f["action"]),"fields":f["fields"]} for f in p.forms],
        "inputs":p.inputs,
        "linked_resources":[urljoin(url,x) for x in p.links if x],
    }
