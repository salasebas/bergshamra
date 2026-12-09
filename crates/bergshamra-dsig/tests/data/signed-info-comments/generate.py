# /// script
# requires-python = ">=3.11"
# dependencies = ["xmlsec"]
# ///
"""Regenerate xmlsec1-signed.xml for the SignedInfo comment tests in src/sign.rs and src/verify.rs.

Signs template.xml with libxmlsec1, as bundled in the python-xmlsec wheel,
and the xmlsec test key rsa-2048-key.pem:

    uv run crates/bergshamra-dsig/tests/data/signed-info-comments/generate.py
"""

from pathlib import Path

import xmlsec
from lxml import etree

HERE = Path(__file__).resolve().parent
KEY = HERE.parents[4] / "test-data" / "keys" / "rsa" / "rsa-2048-key.pem"


def main() -> None:
    doc = etree.parse(HERE / "template.xml")
    xmlsec.tree.add_ids(doc.getroot(), ["Id"])
    signature = xmlsec.tree.find_node(doc.getroot(), xmlsec.constants.NodeSignature)
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_file(str(KEY), xmlsec.constants.KeyDataFormatPem)
    ctx.sign(signature)
    (HERE / "xmlsec1-signed.xml").write_bytes(etree.tostring(doc) + b"\n")


if __name__ == "__main__":
    main()
