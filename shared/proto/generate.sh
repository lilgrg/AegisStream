#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

python3 -m grpc_tools.protoc \
  -I. \
  --python_out=. \
  --grpc_python_out=. \
  threat_intel.proto

# Ensure relative import in generated grpc stub works when imported as shared.proto
if [[ "$OSTYPE" == "darwin"* ]]; then
  sed -i '' 's/^import threat_intel_pb2/from . import threat_intel_pb2/' threat_intel_pb2_grpc.py
else
  sed -i 's/^import threat_intel_pb2/from . import threat_intel_pb2/' threat_intel_pb2_grpc.py
fi

echo "Generated threat_intel_pb2.py and threat_intel_pb2_grpc.py in $SCRIPT_DIR"
