#!/bin/bash

# Step 1: Stop and remove all Docker containers
echo "Stopping and removing all Docker containers..."
docker rm -f $(docker ps -aq)

# Step 2: Remove all Docker images
echo "Removing all Docker images..."
docker rmi -f $(docker images -aq)

# Step 3: Remove all Docker networks
echo "Removing all Docker networks..."
docker network rm $(docker network ls -q) 2>/dev/null || echo "No networks to remove."

# Step 4: Optional - Remove Docker volumes and system cache (uncomment if needed)
echo "Removing all Docker volumes..."
docker volume rm $(docker volume ls -q) 2>/dev/null || echo "No volumes to remove."

# echo "Cleaning up system cache..."
# docker system prune -a -f

echo "All Docker containers, images, and networks have been removed."
