"""Keep the sensor's resolved dependencies and shipped Go toolchain patched."""

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GO_VERSION = "1.26.12"
GO_IMAGE = (
    "golang:1.26.12-alpine3.24@sha256:"
    "331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef"
)


def test_x_net_requirement_sets_a_patched_mvs_floor() -> None:
    # A direct requirement floors MVS selection; stale go.sum entries do not.
    # Reading go.mod must also work in a fresh offline CI job without a module cache.
    result = subprocess.run(
        ["go", "mod", "edit", "-json"],
        cwd=ROOT / "sensor",
        env={**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off"},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    manifest = json.loads(result.stdout)
    assert not manifest["Replace"], "A replacement must not bypass the patched module"
    requirements = [item for item in manifest["Require"] if item["Path"] == "golang.org/x/net"]
    assert len(requirements) == 1
    module = requirements[0]
    # GO-2026-7051 (IDNA) and GO-2026-7052 (HTTP/2 trailers) require v0.64.0.
    assert re.fullmatch(r"v\d+\.\d+\.\d+", module["Version"])
    assert tuple(map(int, module["Version"][1:].split("."))) >= (0, 64, 0)


def test_minimum_go_requires_the_patched_standard_library() -> None:
    # The x/net-only fix does not update net/http in older Go toolchains.
    text = (ROOT / "sensor/go.mod").read_text()
    minimum = re.search(r"^go (\d+\.\d+\.\d+)$", text, re.MULTILINE)
    assert minimum, "Require an explicit patched Go release"
    assert minimum[1] == GO_VERSION


def test_every_ci_go_toolchain_matches_the_security_baseline() -> None:
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    versions = re.findall(r"go-version:\s*'([^']+)'", text)
    assert versions and len(versions) == text.count("uses: actions/setup-go@")
    assert set(versions) == {GO_VERSION}


def test_sensor_builder_uses_the_verified_go_image_digest() -> None:
    lines = (ROOT / "scripts/sensor.Dockerfile").read_text().splitlines()
    assert lines[0] == f"FROM {GO_IMAGE} AS build"
    assert "RUN CGO_ENABLED=1 go test ./... && CGO_ENABLED=1 go build " in "\n".join(lines)


def test_sensor_cgo_runtime_matches_the_verified_builder_base() -> None:
    # Keep the CGO runtime on the same Alpine release as the pinned Go builder.
    runtime = (
        "alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
    )
    lines = (ROOT / "scripts/sensor.Dockerfile").read_text().splitlines()
    assert [line for line in lines if line.startswith("FROM ")][-1] == f"FROM {runtime}"
