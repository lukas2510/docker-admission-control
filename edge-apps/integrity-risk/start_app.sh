#!/bin/bash

# Step 1: Start the mqtt_broker_mosquitto container
echo "Step 1: Starting mqtt_broker_mosquitto"
cd mqtt_broker_mosquitto
docker-compose up -d

# Step 2: Start the my_edge_app container
echo "Step 2: Starting my_edge_app"
cd ../my_edge_app
docker-compose up -d

# Step 3: Start the node_red container
echo "Step 3: Starting node_red"
cd ../node_red
docker-compose up -d
sleep 10

# Step 4: Verify all containers are running
echo "Step 4: Verifying all containers are running"
docker ps

echo "All steps completed successfully."
