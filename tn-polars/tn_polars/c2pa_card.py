"""A C2PA-signed release card: Content Credentials over the release evidence.

C2PA embeds manifests in supported media, and parquet is not one. The card is
a small PNG that quotes the release manifest's identifying facts, and the C2PA
manifest signed into the card carries those facts as an assertion. Verifying
the card therefore verifies a signed statement of what was released.
"""

from importlib.metadata import version
import json

from PIL import Image, ImageDraw

ASSERTION_LABEL = "tn.polars.release"


def make_release_card(manifest, out_png):
    """Render the human-readable card the C2PA manifest gets embedded into."""
    image = Image.new("RGB", (640, 220), "white")
    draw = ImageDraw.Draw(image)
    draw.rectangle([4, 4, 635, 215], outline=(23, 32, 51), width=2)
    lines = (
        "GovernedPolars release",
        f"policy: {manifest['policy_ref']}",
        f"file sha256: {manifest['file_sha256'][:32]}...",
        f"covered columns: {', '.join(manifest['covered_columns']) or 'none'}",
        f"label: {manifest['sensitivity_label']['name']}",
    )
    for index, line in enumerate(lines):
        draw.text((20, 24 + index * 34), line, fill=(23, 32, 51))
    image.save(out_png)
    return out_png


def release_assertion(manifest):
    """The claim the signed card makes about the exact release."""
    return {
        "label": ASSERTION_LABEL,
        "data": {
            "policy_ref": manifest["policy_ref"],
            "compiled_policy_sha256": manifest["compiled_policy_sha256"],
            "file_sha256": manifest["file_sha256"],
            "covered_columns": manifest["covered_columns"],
            "sensitivity_label": manifest["sensitivity_label"]["name"],
        },
    }


def sign_release_card(manifest, card_png, signed_png, *, cert_pem, key_pem,
                      alg="es256"):
    """Embed and sign a C2PA manifest carrying the release assertion."""
    from c2pa import Builder, C2paSignerInfo, Signer

    creation = {
        "action": "c2pa.created",
        "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia",
    }
    claim = {
        "claim_generator_info": [{"name": "tn-polars", "version": version("tn-polars")}],
        "title": "GovernedPolars release card",
        "assertions": [
            {"label": "c2pa.actions.v2", "data": {"actions": [creation]}},
            release_assertion(manifest),
        ],
    }
    info = C2paSignerInfo(alg=alg.encode(), sign_cert=cert_pem, private_key=key_pem,
                          ta_url=None)
    signer = Signer.from_info(info)
    builder = Builder(json.dumps(claim))
    with open(card_png, "rb") as source, open(signed_png, "wb") as dest:
        builder.sign(signer, "image/png", source, dest)
    return signed_png


def read_release_card(signed_png, *, trust_anchors=None):
    """Read a trusted card using configured C2PA roots or independent PEM anchors."""
    from c2pa import Context, Reader

    settings = {"verify": {"verify_after_reading": True, "verify_trust": True}}
    if trust_anchors is not None:
        settings["trust"] = {"trust_anchors": trust_anchors}
    with open(signed_png, "rb") as stream:
        context = Context.from_dict(settings)
        store = json.loads(Reader("image/png", stream, context=context).json())
    validation = store.get("validation_results", {}).get("activeManifest", {})
    if store.get("validation_state") != "Trusted" or not validation or validation.get("failure"):
        raise ValueError("Expected a valid release card from a trusted signer")
    manifest = store["manifests"][store["active_manifest"]]
    claims = [item["data"] for item in manifest.get("assertions", [])
              if item.get("label") == ASSERTION_LABEL]
    if len(claims) != 1:
        raise ValueError("Expected one signed TN release assertion")
    return claims[0]
