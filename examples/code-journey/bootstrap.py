"""Record and verify a simulated logo and repository bootstrap offline."""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

from hornet_cpl import (
    CPLEmitter,
    CPLRecord,
    InputRef,
    MemoryRecordStore,
    ProviderRef,
    Signer,
    build_export_inventory,
    collect,
    generate_keypair,
    parse_strict,
    verify_export_inventory,
)
from hornet_cpl import pel

HERE = Path(__file__).resolve().parent
DEFAULT_ARTIFACT = HERE.parents[1] / "media-kit" / "logo.png"
MEDIA = "logo.png"
OBSERVATIONS = "observations.json"
BUNDLE = "logo.png.provenance.json"
KEYS = "example-keys.json"
BOOTSTRAP = "x-example-bootstrap"
INVENTORY = "x-hcpl-export-inventory"

BRIEF = (
    "Propose a name and design for an open-source provenance verifier. "
    "Use HORNET Provenance and make the mark recognizable as a favicon. "
    "Keep the new repository private and start it with a blank README and a media-kit folder. "
    "Include a unicorn horn in the mark."
)
LOCAL_SYSTEM = "Make an implementation plan from the brief. The operator approves external actions."
COMMERCIAL_SYSTEM = (
    "Turn the plan into a concrete image-generation prompt with an exact output format."
)


def to_bytes(value: object) -> bytes:
    """Serialize structured tool values with PEL canonical JSON."""
    return pel.canonicalize(value) + b"\n"


def inspect_png(data: bytes) -> dict[str, int | str]:
    """Read the PNG header and hash the exact file, including non-image bytes."""
    if len(data) < 33 or data[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":
        raise ValueError("expected a PNG with an IHDR header")
    width, height = struct.unpack(">II", data[16:24])
    return {
        "media_type": "image/png",
        "byte_length": len(data),
        "width": width,
        "height": height,
        "content_hash": pel.content_hash(data),
    }


def record(out: Path, artifact: Path) -> None:
    """Execute local model and tool stubs and sign what this harness observes."""
    image = artifact.read_bytes()
    image_info = inspect_png(image)
    seed, _ = generate_keypair()
    signer = Signer(seed, "bootstrap-example-observer")
    emitter = CPLEmitter()
    objects: dict[str, dict[str, str | bool]] = {MEDIA: {"artifact": True}}
    steps: dict[str, dict] = {}
    ancestors: list[CPLRecord] = []

    def save_text(name: str, text: str) -> str:
        objects[name] = {"text": text}
        return name

    def payload(name: str) -> bytes:
        return image if name == MEDIA else str(objects[name]["text"]).encode("utf-8")

    def capture(
        step: str,
        producer_type: str,
        producer_id: str,
        operation: str,
        output: str,
        *,
        inputs: tuple[str, ...] = (),
        parents: tuple[CPLRecord, ...] = (),
        prompt_names: tuple[str, str] | None = None,
        provider: ProviderRef | None = None,
    ) -> CPLRecord:
        prompts = {}
        if prompt_names:
            prompts = dict(zip(("system_prompt", "input_prompt"), prompt_names))
        receipt = emitter.emit(
            producer_type,
            producer_id,
            operation,
            payload(output),
            producer_version="simulation-v1",
            execution_environment="local",
            parent_records=parents,
            input_refs=[
                InputRef.for_content("document", name, payload(name)) for name in inputs
            ],
            system_prompt=(
                payload(prompts["system_prompt"]).decode("utf-8") if prompts else None
            ),
            input_prompt=(
                payload(prompts["input_prompt"]).decode("utf-8") if prompts else None
            ),
            parameters={"temperature": 0, "max_tokens": 256} if prompts else None,
            models_used=[producer_id] if prompts else None,
            provider_refs=[provider] if provider else None,
            extensions={BOOTSTRAP: {"mode": "simulation", "step": step}},
            signer=signer,
        )
        ancestors.append(receipt)
        steps[step] = {"record_id": receipt.record_id, "output": output, **prompts}
        return receipt

    # The model stubs substitute fixture text at the exact observation boundary
    # where a real adapter would capture the decoded answer.
    brief = save_text("operator-brief.txt", BRIEF)
    local_request = save_text(
        "local-input.txt", f"Plan the repository and logo bootstrap.\n\n{BRIEF}"
    )
    plan_text = (
        "Use HORNET Provenance and the slug hornet-provenance. Start with a private "
        "repository, blank README, and media kit. Ask for a midnight-and-amber "
        "hornet badge with a striped unicorn horn and a verification checkmark."
    )
    plan = capture(
        "local-plan",
        "local_llm",
        "ollama:llama3.2",
        "generate",
        save_text("local-answer.txt", plan_text),
        inputs=(brief,),
        prompt_names=(save_text("local-system.txt", LOCAL_SYSTEM), local_request),
    )
    commercial_request = save_text(
        "commercial-input.txt",
        f"Write one image prompt from this reviewed local plan.\n\n{plan_text}",
    )
    image_prompt = (
        "A front-facing geometric hornet in midnight ink and amber. A tall striped "
        "unicorn horn rises between two angular antennae. The face includes a broad "
        "verification checkmark. Transparent alpha, square crop, no text, simple at 16 px."
    )
    prompt = capture(
        "commercial-prompt",
        "external_llm",
        "openai:gpt-4o-mini",
        "generate",
        save_text("commercial-answer.txt", image_prompt),
        parents=(plan,),
        prompt_names=(
            save_text("commercial-system.txt", COMMERCIAL_SYSTEM),
            commercial_request,
        ),
        provider=ProviderRef("openai", "sim-openai-0001"),
    )

    # The image tool stands in for generation by returning the committed sample PNG.
    # Neither text adapter nor any tool connects to a provider or creates a repo.
    render_args = save_text(
        "render-request.json",
        to_bytes(
            {"format": "image/png", "output": MEDIA, "prompt": image_prompt}
        ).decode("utf-8"),
    )
    render = capture(
        "render-logo",
        "tool",
        "fixture-image-renderer",
        "generate",
        MEDIA,
        inputs=(render_args,),
        parents=(prompt,),
    )
    inspect_args = save_text(
        "inspect-request.json",
        to_bytes({"artifact": MEDIA, "checks": ["png-header", "sha256"]}).decode(
            "utf-8"
        ),
    )
    inspection = capture(
        "inspect-logo",
        "tool",
        "png-inspector",
        "verify",
        save_text("inspect-answer.json", to_bytes(image_info).decode("utf-8")),
        inputs=(inspect_args,),
        parents=(render,),
    )
    repo_args = save_text(
        "repository-request.json",
        to_bytes(
            {
                "name": "hornet-provenance",
                "visibility": "private",
                "files": {
                    "README.md": "",
                    "media-kit/logo.png": image_info["content_hash"],
                },
            }
        ).decode("utf-8"),
    )
    repo = capture(
        "repository-bootstrap",
        "tool",
        "fixture-repository-service",
        "compose",
        save_text(
            "repository-answer.json",
            to_bytes(
                {
                    "mode": "simulation",
                    "result": "private repository, blank README, and media kit",
                    "performed_remote_action": False,
                }
            ).decode("utf-8"),
        ),
        inputs=(repo_args,),
        parents=(plan, inspection),
    )
    observed = to_bytes({"mode": "simulation", "objects": objects, "steps": steps})
    terminal = emitter.emit(
        "orchestrator",
        "bootstrap-example",
        "compose",
        image,
        input_refs=[InputRef.for_content("document", OBSERVATIONS, observed)],
        parent_records=[repo, render],
        extensions={
            BOOTSTRAP: {"mode": "simulation", "step": "logo-export"},
            INVENTORY: build_export_inventory(ancestors),
        },
        signer=signer,
    )
    out.mkdir(parents=True, exist_ok=False)
    (out / OBSERVATIONS).write_bytes(observed)
    bundle = collect(terminal, MemoryRecordStore([*ancestors, terminal]), MEDIA)
    (out / BUNDLE).write_bytes(to_bytes(bundle))
    (out / KEYS).write_bytes(
        to_bytes(
            [
                {
                    "algorithm": "ed25519",
                    "public_key": signer.public_key_b64url,
                    "key_id": signer.key_id,
                    "signer_id": "bootstrap-example-observer",
                }
            ]
        )
    )


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(run: Path, artifact: Path, keys: Path) -> dict:
    """Verify the signed bundle first, then check all disclosed bytes offline."""
    image = artifact.read_bytes()
    bundle_bytes = (run / BUNDLE).read_bytes()
    trust = keys.read_bytes()
    report = verify_export_inventory(bundle_bytes, trust, artifact=image)
    require(
        report.valid and report.chain.artifact_checked,
        "bundle verification failed: "
        + str(
            report.chain.error_code
            or (report.inventory and report.inventory.error_code)
        ),
    )
    require(
        all(row["signed"] is True for row in report.chain.records), "unsigned receipt"
    )
    media_info = inspect_png(image)
    bundle = parse_strict(bundle_bytes)
    receipts, terminal = bundle["records"][:-1], bundle["records"][-1]
    observed = (run / OBSERVATIONS).read_bytes()
    external_terminal = [
        ref for ref in terminal["input_refs"] if ref["ref_type"] != "cpl_record"
    ]
    require(
        external_terminal
        == [
            {
                "ref_type": "document",
                "ref_id": OBSERVATIONS,
                "hash": pel.content_hash(observed),
            }
        ],
        "signed observations digest mismatch",
    )
    manifest = parse_strict(observed)
    require(manifest["mode"] == "simulation", "missing simulation label")
    objects, steps = manifest["objects"], manifest["steps"]
    used_names: set[str] = set()

    def get_object(name: str) -> bytes:
        row = objects[name]
        used_names.add(name)
        if name == MEDIA and row == {"artifact": True}:
            return image
        require(
            row.keys() == {"text"} and isinstance(row["text"], str),
            f"bad object: {name}",
        )
        return row["text"].encode("utf-8")

    prompt_fields = {
        "input_prompt": "input_hash",
        "system_prompt": "system_prompt_hash",
    }
    prompt_count = 0
    external_count = 0
    seen: set[str] = set()
    for receipt in receipts:
        tag = receipt["extensions"][BOOTSTRAP]
        step = tag["step"]
        require(tag["mode"] == "simulation" and step not in seen, f"bad step: {step}")
        seen.add(step)
        entry = steps[step]
        output = get_object(entry["output"])
        require(
            entry["record_id"] == receipt["record_id"], f"receipt ID mismatch: {step}"
        )
        require(
            pel.content_hash(output) == receipt["integrity"]["content_hash"],
            f"output digest mismatch: {step}",
        )
        if step == "inspect-logo":
            require(
                parse_strict(output) == media_info, "media inspection output mismatch"
            )
        for reference in receipt["input_refs"]:
            if reference["ref_type"] == "cpl_record":
                continue
            ref_id = reference["ref_id"]
            require(
                pel.content_hash(get_object(ref_id)) == reference["hash"],
                f"input digest mismatch: {step}/{ref_id}",
            )
            external_count += 1
        transformation = receipt["transformation"]
        for label, field in prompt_fields.items():
            require(
                (label in entry) == (field in transformation),
                f"prompt coverage: {step}/{label}",
            )
            if label in entry:
                require(
                    pel.prompt_hash(get_object(entry[label])) == transformation[field],
                    f"prompt digest mismatch: {step}/{label}",
                )
                prompt_count += 1
    require(
        seen == steps.keys() and used_names == objects.keys(), "unbound disclosures"
    )
    require(
        terminal["extensions"][BOOTSTRAP]
        == {"mode": "simulation", "step": "logo-export"},
        "unexpected terminal receipt",
    )
    return {
        "valid": True,
        "mode": "simulation",
        "signed_receipts": len(receipts) + 1,
        "verified_step_outputs": len(receipts),
        "verified_prompts": prompt_count,
        "verified_external_inputs": external_count + 1,
        "artifact": media_info,
        "inventory_verified": True,
        "steps": sorted(seen),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for command in ("record", "verify"):
        subparser = subcommands.add_parser(command)
        subparser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT)
        if command == "record":
            subparser.add_argument("--out", type=Path, required=True)
        else:
            subparser.add_argument("--run", type=Path, default=HERE / "bootstrap-demo")
            subparser.add_argument("--keys", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "record":
            record(args.out, args.artifact)
        else:
            print(json.dumps(verify(args.run, args.artifact, args.keys), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"bootstrap: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
