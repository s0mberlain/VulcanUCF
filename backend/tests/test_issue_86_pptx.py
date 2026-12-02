# ruff: noqa: F811
"""Issue #86: PowerPoint presentations (.pptx) as interview evidence."""

import io
import zipfile

import pytest

from tests.test_interviews import new_system, start
from tests.test_issues_32_36 import PDF, analyst, upload  # noqa: F401
from tests.test_proj4_rounds import scopes, setup  # noqa: F401


def office_zip(main_part: str) -> bytes:
    """A minimal Office Open XML package with the given main part."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr(main_part, '<?xml version="1.0"?><root/>')
    return buf.getvalue()


PPTX = office_zip("ppt/presentation.xml")
DOCX = office_zip("word/document.xml")


def test_pptx_is_accepted_as_evidence_and_only_downloaded(analyst):
    iv = start(analyst, new_system(analyst)["id"])
    a = upload(analyst, iv["id"], "Architecture review.pptx", PPTX)
    assert (a["kind"], a["viewable"], a["size"]) == ("presentation", False, len(PPTX))
    r = analyst.get(f"/api/interview-attachments/{a['id']}/content")
    assert r.status_code == 200 and r.content == PPTX
    # never shown inline: downloaded with a neutral type
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(
    "data",
    [
        DOCX,  # a Word file renamed to .pptx
        b"PK\x03\x04" + b"\x00" * 32,  # ZIP header, but no archive
        PDF,
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32,  # old binary .ppt renamed
    ],
)
def test_fake_pptx_is_refused(analyst, data):
    iv = start(analyst, new_system(analyst)["id"])
    r = analyst.post(
        f"/api/interviews/{iv['id']}/attachments",
        files={"file": ("slides.pptx", io.BytesIO(data), "application/octet-stream")},
    )
    assert r.status_code == 422 and "does not match a .pptx file" in r.text


def test_refused_type_message_names_pptx(analyst):
    iv = start(analyst, new_system(analyst)["id"])
    r = analyst.post(
        f"/api/interviews/{iv['id']}/attachments",
        files={"file": ("notes.txt", io.BytesIO(b"hello"), "text/plain")},
    )
    assert r.status_code == 422 and "PowerPoint (.pptx)" in r.text


def test_test_attachments_still_refuse_pptx(setup):
    """Presentations are interview evidence only; purple team tests keep their file types."""
    tid = setup["t"]["id"]
    r = setup["rt"].post(
        f"/api/tests/{tid}/attachments",
        files={"file": ("slides.pptx", io.BytesIO(PPTX), "application/octet-stream")},
    )
    assert r.status_code == 422 and "not accepted" in r.text
