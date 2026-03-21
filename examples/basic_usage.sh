#!/bin/bash
# Basic UMPC Usage Example
# This script demonstrates basic usage of UMPC CLI tools

set -e

echo "=== UMPC Basic Usage Example ==="
echo ""

# Step 1: Generate issuer key pair
echo "Step 1: Generating issuer key pair..."
go run cmd/issuer/main.go -command=generate-keys -key-file=issuer_keypair.json
echo ""

# Step 2: Issue credential to user
echo "Step 2: Issuing credential to user 'alice'..."
go run cmd/issuer/main.go -command=issue \
    -key-file=issuer_keypair.json \
    -user-id=alice \
    -attributes=authorized \
    -output=credential_alice.json \
    -password=secret123
echo ""

# Step 3: Start coordinator service (in background)
echo "Step 3: Starting coordinator service..."
go run cmd/coordinator/main.go -command=start \
    -port=8080 \
    -issuer-pk=issuer_keypair.json \
    -session=test_session_001 \
    -function=sum \
    -min-participants=2 \
    -max-participants=5 &
COORDINATOR_PID=$!
sleep 2
echo "Coordinator started (PID: $COORDINATOR_PID)"
echo ""

# Step 4: User joins session
echo "Step 4: User 'alice' joining session..."
go run cmd/participant/main.go -command=join \
    -coordinator=http://localhost:8080 \
    -credential=credential_alice.json \
    -session=test_session_001 \
    -password=secret123
echo ""

# Step 5: User submits input
echo "Step 5: User 'alice' submitting input..."
go run cmd/participant/main.go -command=submit-input \
    -coordinator=http://localhost:8080 \
    -credential=credential_alice.json \
    -session=test_session_001 \
    -input=32 \
    -password=secret123
echo ""

# Cleanup
echo "Cleaning up..."
kill $COORDINATOR_PID 2>/dev/null || true
rm -f issuer_keypair.json credential_alice.json
echo "Done!"

