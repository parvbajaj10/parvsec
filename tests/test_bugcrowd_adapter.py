"""bugcrowd-adapter turns a Bugcrowd session into a hard-gating context pack.
The network/browser parts need a live session, but the load-bearing parsing -
separating in-scope from out-of-scope hosts in the rendered brief, and cookie
handling - is pure and gets tested here against a representative brief layout.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bcadapter", ROOT / "scripts" / "bugcrowd-adapter.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)

# a representative rendered-brief body: in-scope table, out-of-scope table with a
# "Known issues" column header (the exact thing that broke the naive parser), then
# the Safe Harbor section.
BRIEF = """Overview Description Targets
In scope
Payment reward chart P1 P2 P3
Name / Location Tags Known issues
https://www.acme-autos.example Java Cloudflare 9
https://member.healthportal.example ASP.NET 19
https://lifeapi.adtech.example API Testing 2
Out of scope
All targets listed in this PDF are considered out of scope.
Name / Location Tags Known issues
https://jobs.medplace.example 0
https://checkout.healthportal.example 0
Any domain not listed may not be eligible.
Shared Code Base
Submissions on a domain where a fix would resolve ...
Focus Areas
Access to the Database
Safe Harbor
When conducting vulnerability research according to this policy ...
"""


def test_separates_in_and_out_of_scope():
    sc = bc.extract_scope(BRIEF)
    assert "https://www.acme-autos.example" in sc["in_scope"]
    assert "https://member.healthportal.example" in sc["in_scope"]
    assert "https://lifeapi.adtech.example" in sc["in_scope"]
    # out-of-scope hosts must NOT leak into in-scope
    assert "https://jobs.medplace.example" not in sc["in_scope"]
    assert "https://checkout.healthportal.example" not in sc["in_scope"]
    # and must be captured as out-of-scope (the column-header truncation bug)
    assert "https://jobs.medplace.example" in sc["out_of_scope"]
    assert "https://checkout.healthportal.example" in sc["out_of_scope"]


def test_known_issues_column_header_does_not_truncate_out_of_scope():
    # regression: 'Known issues' as a column header must not end the region early
    sc = bc.extract_scope(BRIEF)
    assert len(sc["out_of_scope"]) == 2


def test_cookie_objects_from_header():
    objs = bc.cookie_objects("a=1; b=2; _bugcrowd_session=xyz")
    names = {o["name"]: o["value"] for o in objs}
    assert names == {"a": "1", "b": "2", "_bugcrowd_session": "xyz"}
    assert all(o["domain"] == ".bugcrowd.com" and o["path"] == "/" for o in objs)


def test_read_jar_netscape_format(tmp_path):
    jar = tmp_path / "cookies.txt"
    jar.write_text("# Netscape HTTP Cookie File\n"
                   ".bugcrowd.com\tTRUE\t/\tTRUE\t0\t_bugcrowd_session\ttok123\n")
    header = bc.read_jar(str(jar))
    assert "_bugcrowd_session=tok123" in header
