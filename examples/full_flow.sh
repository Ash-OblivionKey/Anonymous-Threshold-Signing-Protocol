#!/bin/bash
# Full UMPC Flow Example
# Demonstrates complete MPC flow with multiple participants

set -e

echo "=== UMPC Full Flow Example ==="
echo ""

# Cleanup from previous runs
rm -f issuer_keypair.json credential_*.json revocation_list.json

# Step 1: Generate issuer key pair
echo "Step 1: Generating issuer key pair..."
go run cmd/issuer/main.go -command=generate-keys -key-file=issuer_keypair.json
echo ""

# Step 2: Issue credentials to multiple users
echo "Step 2: Issuing credentials to users..."
for user in alice bob charlie; do
    echo "  Issuing credential to $user..."
    go run cmd/issuer/main.go -command=issue \
        -key-file=issuer_keypair.json \
        -user-id=$user \
        -attributes=authorized \
        -output=credential_${user}.json \
        -password=secret123
done
echo ""

# Step 3: Start coordinator service
echo "Step 3: Starting coordinator service..."
go run cmd/coordinator/main.go -command=start \
    -port=8080 \
    -issuer-pk=issuer_keypair.json \
    -session=full_flow_session \
    -function=sum \
    -min-participants=2 \
    -max-participants=5 &
COORDINATOR_PID=$!
sleep 3
echo "Coordinator started (PID: $COORDINATOR_PID)"
echo ""

# Step 4: Users join session
echo "Step 4: Users joining session..."
for user in alice bob charlie; do
    echo "  $user joining..."
    go run cmd/participant/main.go -command=join \
        -coordinator=http://localhost:8080 \
        -credential=credential_${user}.json \
        -session=full_flow_session \
        -password=secret123
    sleep 1
done
echo ""

# Step 5: Users submit inputs
echo "Step 5: Users submitting inputs..."
INPUTS=("32" "64" "96")  # Hex values (raw bytes or canonical field elements)
i=0
for user in alice bob charlie; do
    echo "  $user submitting input ${INPUTS[$i]}..."
    go run cmd/participant/main.go -command=submit-input \
        -coordinator=http://localhost:8080 \
        -credential=credential_${user}.json \
        -session=full_flow_session \
        -input=${INPUTS[$i]} \
        -password=secret123
    sleep 1
    i=$((i+1))
done
echo ""

# Step 6: Execute MPC (would be done by coordinator)
echo "Step 6: MPC execution..."
echo "  (In production, coordinator would execute MPC automatically)"
echo "  (For this example, coordinator is running and would execute when ready)"
echo ""

# Cleanup
echo "Cleaning up..."
kill $COORDINATOR_PID 2>/dev/null || true
sleep 1
rm -f issuer_keypair.json credential_*.json revocation_list.json
echo "Done!"
