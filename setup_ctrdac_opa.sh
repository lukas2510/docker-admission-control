#!/bin/bash

# Function to colorize log output
echo_with_color() {
  local color_code=$1
  local message=$2
  echo -e "\033[${color_code}m${message}\033[0m"
}

echo_with_color "33" "Creating a diriectory for logs..."
mkdir -p logs

# Check if containerd is running
echo_with_color "33" "Checking if containerd is running..."

if systemctl is-active --quiet containerd; then
  echo_with_color "32" "containerd is already running."
else
  echo_with_color "31" "containerd is not running. Starting it..."
  systemctl start containerd
fi

# Stop docker
echo_with_color "33" "Stopping Docker..." | tee -a logs/setup.log
systemctl stop docker | tee -a logs/setup.log

# Tail logs for the existing containerd
echo_with_color "33" "Tailing logs for containerd..." | tee -a logs/containerd.log
journalctl -u containerd -f >> logs/containerd.log 2>&1 &

# Give containerd a moment to stabilize
sleep 5

# Start OPA
echo_with_color "33" "Starting OPA..." | tee -a logs/opa.log
opa run --server policies/ --log-level debug >> logs/opa.log 2>&1 &

# Give OPA a moment to initialize
sleep 5

# Start ctrdac
echo_with_color "33" "Starting ctrdac..." | tee -a logs/ctrdac.log
./ctrdac -proxy-listener-socket /tmp/ctrdac.sock -validating-webhook http://localhost:8181/v0/data/system/main -containerd-socket /var/run/containerd/containerd.sock >> logs/ctrdac.log 2>&1 &

# Give ctrdac a moment to initialize
sleep 5

# Restart dockerd pointing to ctrdac
echo_with_color "33" "Restarting Docker with ctrdac..." | tee -a logs/dockerd.log
dockerd --containerd /tmp/ctrdac.sock >> logs/dockerd.log 2>&1 &

# Check if dockerd is running
echo_with_color "33" "Checking if dockerd is running..."
if pgrep -x "dockerd" > /dev/null; then
  echo_with_color "32" "dockerd is running."
else
  echo_with_color "31" "dockerd failed to start. Check dockerd.log for errors."
fi

# Confirm setup
echo_with_color "32" "Setup complete. Check logs to verify services are running." | tee -a logs/setup.log

# Start log monitoring in the background and display logs on the console
echo_with_color "34" "Starting log monitoring in the background..."
tail -f logs/setup.log logs/containerd.log logs/opa.log logs/ctrdac.log logs/dockerd.log &
