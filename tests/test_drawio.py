import base64
import urllib.parse
import zlib

import pytest

from secai.design_input import DesignInputError, read_design_file_checked
from secai.drawio import DrawioError, drawio_text

MODEL = """<mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>
<mxCell id="z1" value="Internet" style="swimlane;" vertex="1" parent="1"/>
<mxCell id="z2" value="Internal network" style="swimlane;" vertex="1" parent="1"/>
<mxCell id="a" value="Web &lt;b&gt;App&lt;/b&gt;" style="rounded=1;" vertex="1" parent="z1"/>
<mxCell id="b" value="Orders DB" style="shape=cylinder3;" vertex="1" parent="z2"/>
<mxCell id="u" value="Customer" style="shape=umlActor;" vertex="1" parent="1"/>
<mxCell id="e1" value="SQL" edge="1" source="a" target="b" parent="1"/>
<mxCell id="e2" edge="1" source="u" target="a" parent="1"/>
<mxCell id="e3" edge="1" source="a" parent="1"/>
</root></mxGraphModel>"""


def _file(tmp_path, body, name="d.drawio"):
    p = tmp_path / name
    p.write_text(body)
    return p


def test_a_plain_diagram_gives_components_boundaries_and_flows(tmp_path):
    text, notes = drawio_text(("<mxfile><diagram name='p'>" + MODEL + "</diagram></mxfile>").encode(), "d.drawio")
    assert "Web App (component, inside Internet)" in text and "Orders DB (data store, inside Internal network)" in text
    assert "Customer (external actor)" in text and "<b>" not in text
    assert "Internet contains: Web App" in text
    assert "Web App -> Orders DB: SQL (crosses a trust boundary)" in text and "Customer -> Web App" in text
    assert notes == ["an arrow with a loose end (no component at one side) was left out"]


def test_a_compressed_diagram_is_inflated(tmp_path):
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = base64.b64encode(comp.compress(urllib.parse.quote(MODEL).encode()) + comp.flush()).decode()
    text, _ = drawio_text(f"<mxfile><diagram>{body}</diagram></mxfile>".encode())
    assert "Orders DB (data store" in text


def test_entities_and_garbage_are_refused(tmp_path):
    with pytest.raises(DrawioError, match="DOCTYPE"):
        drawio_text(b'<!DOCTYPE x [<!ENTITY a "aaaa">]><mxfile><diagram>&a;</diagram></mxfile>')
    with pytest.raises(DrawioError):
        drawio_text(b"<mxfile><diagram>not base64 at all !!</diagram></mxfile>")
    with pytest.raises(DrawioError, match="no labelled shapes"):
        drawio_text(b"<mxfile><diagram><mxGraphModel><root><mxCell id='0'/></root></mxGraphModel></diagram></mxfile>")


def test_the_design_loader_reads_a_drawio_file_and_reports_a_refusal_as_a_design_error(tmp_path):
    text, _ = read_design_file_checked(_file(tmp_path, "<mxfile><diagram>" + MODEL + "</diagram></mxfile>"))
    assert "Data flows" in text
    with pytest.raises(DesignInputError, match="DOCTYPE"):
        read_design_file_checked(_file(tmp_path, "<!DOCTYPE a><mxfile/>", "bad.drawio"))


def test_real_drawio_files_are_read_and_a_parent_cycle_cannot_hang_the_reader():
    """third_party/drawio-threatmodeling (MIT): the compressed example used to loop forever, because cells without an id were all stored under the key None and made a parent cycle."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "third_party" / "drawio-threatmodeling"
    text, _ = drawio_text((root / "example_dfd.xml").read_bytes(), "dfd")
    assert "Internet" in text and "Data Center (Protected)" in text and "## Data flows" in text
    tree, _ = drawio_text((root / "example_attacktree.xml").read_bytes(), "tree")
    assert "Open Safe" in tree and "Open Safe -> Pick Lock" in tree
    cyc = ('<mxGraphModel><root><mxCell id="a" parent="b"/><mxCell id="b" parent="a"/>'
           '<mxCell id="n" value="Node" vertex="1" parent="a"/><mxCell id="m" value="Other" vertex="1" parent="a"/></root></mxGraphModel>')
    assert "Node" in drawio_text(cyc.encode(), "cycle")[0]
