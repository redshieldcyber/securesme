#!/bin/bash

# --- 1. CONFIGURATION (EDIT THESE WITH NEW TOKENS) ---
GH_USER="redshieldcyber"
GH_TOKEN="ghp***********" 
REPO_NAME="securesme"
DOMAIN="redshieldcyber.io"
CF_API_TOKEN="BRp**********"
GIT_BRANCH="master"  # Explicitly set to master branch

echo "🚀 Starting RedShield Production Deployment..."
echo "📌 Branch: $GIT_BRANCH"

# --- 2. CLEANUP ---
echo "🧹 Cleaning up old containers and data..."
# Force stop and remove everything to ensure no file locks
if [ -d "/home/ubuntu/$REPO_NAME/redshield" ]; then
    sudo docker compose -f /home/ubuntu/$REPO_NAME/redshield/docker-compose.yml down -v 2>/dev/null
fi
sudo rm -rf /home/ubuntu/$REPO_NAME

# --- 3. SYSTEM DEPENDENCIES ---
echo "🛠️ Installing dependencies..."
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg nginx

# Official Docker Installation
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg --yes
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker

# --- 4. SWAP MEMORY ---
if [ ! -f /swapfile ]; then
    echo "🧠 Setting up Swap..."
    sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile
    sudo mkswap /swapfile && sudo swapon /swapfile
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
fi

# --- 5. CLONE REPO (MASTER BRANCH) ---
echo "📥 Cloning Repository from $GIT_BRANCH branch..."
cd /home/ubuntu

# Clone and explicitly checkout master branch
git clone https://$GH_USER:$GH_TOKEN@github.com/$GH_USER/$REPO_NAME.git
cd /home/ubuntu/$REPO_NAME || exit 1

# Ensure we're on the master branch
git checkout $GIT_BRANCH
git pull origin $GIT_BRANCH

# Verify we're on the correct branch
CURRENT_BRANCH=$(git branch --show-current)
echo "✅ Currently on branch: $CURRENT_BRANCH"

if [ "$CURRENT_BRANCH" != "$GIT_BRANCH" ]; then
    echo "❌ ERROR: Expected to be on $GIT_BRANCH but on $CURRENT_BRANCH"
    exit 1
fi

cd redshield || exit 1

# --- 6. DATABASE DIRECTORY SETUP ---
echo "🔐 Setting up Database Permissions..."
mkdir -p ./data/reports

# Set proper ownership and permissions
sudo chown -R 1000:1000 ./data
sudo chmod -R 755 ./data

# --- 7. ENV CONFIG ---
echo "⚙️  Creating environment configuration..."
cat <<EOF > .env
ADMIN_USER=admin
ADMIN_PASS=Jbn_1234
REDIS_URL=redis://broker:6379/0
NMAP_PATH=/usr/bin/nmap
NUCLEI_PATH=/usr/local/bin/nuclei
EOF

# --- 8. NGINX SETUP ---
echo "🌐 Configuring Nginx..."
sudo mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
sudo tee /etc/nginx/sites-available/redshield <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    
    client_max_body_size 10M;
    
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        
        # WebSocket support (if needed)
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF

sudo ln -sf /etc/nginx/sites-available/redshield /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default

# Test nginx config before restarting
if sudo nginx -t; then
    sudo systemctl restart nginx
    echo "✅ Nginx configured successfully"
else
    echo "❌ Nginx configuration error!"
    exit 1
fi

# --- 9. CLOUDFLARE DDNS AUTOMATION ---
echo "☁️  Setting up Cloudflare DDNS..."
mkdir -p ~/scripts

cat <<'DDNS_SCRIPT' > ~/scripts/ddns.sh
#!/bin/bash
DOMAIN="redshieldcyber.io"
CF_API_TOKEN="BRp**********"

# Get current public IP
IP=$(curl -s https://api.ipify.org)

# Get Cloudflare Zone ID
ZONE_ID=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=$DOMAIN" \
    -H "Authorization: Bearer $CF_API_TOKEN" \
    -H "Content-Type: application/json" | grep -Po '(?<="id":")[^"]*' | head -1)

# Get DNS Record ID
RECORD_ID=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records?name=$DOMAIN" \
    -H "Authorization: Bearer $CF_API_TOKEN" \
    -H "Content-Type: application/json" | grep -Po '(?<="id":")[^"]*' | head -1)

# Update DNS Record
UPDATE_RESULT=$(curl -s -X PUT "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records/$RECORD_ID" \
    -H "Authorization: Bearer $CF_API_TOKEN" \
    -H "Content-Type: application/json" \
    --data "{\"type\":\"A\",\"name\":\"$DOMAIN\",\"content\":\"$IP\",\"ttl\":120,\"proxied\":true}")

if echo "$UPDATE_RESULT" | grep -q '"success":true'; then
    echo "[$(date)] ✅ DNS updated: $DOMAIN -> $IP"
else
    echo "[$(date)] ❌ DNS update failed"
fi
DDNS_SCRIPT

chmod +x ~/scripts/ddns.sh

# Set up cron jobs
echo "⏰ Setting up cron jobs..."
(crontab -l 2>/dev/null | grep -v "$REPO_NAME" | grep -v "ddns.sh") | crontab -
(crontab -l 2>/dev/null; echo "@reboot sleep 30 && cd /home/ubuntu/$REPO_NAME/redshield && /usr/bin/docker compose up -d") | crontab -
(crontab -l 2>/dev/null; echo "*/5 * * * * /home/ubuntu/scripts/ddns.sh >> /home/ubuntu/ddns.log 2>&1") | crontab -

echo "✅ Cron jobs configured"

# --- 10. DOCKER COMPOSE BUILD & LAUNCH ---
echo "🏗️  Building Docker containers..."
sudo docker compose build --no-cache

echo "🚀 Starting containers..."
sudo docker compose up -d

echo "⏳ Waiting 30 seconds for containers to initialize..."
sleep 30

# --- 11. DATABASE INITIALIZATION ---
echo "💿 Initializing Database..."

# Check if container is running
if ! sudo docker compose ps | grep -q "web.*running"; then
    echo "❌ Web container is not running!"
    sudo docker compose logs web
    exit 1
fi

# Initialize database
if sudo docker compose exec -T web python init_db.py; then
    echo "✅ Database initialized successfully!"
else
    echo "⚠️  Database initialization failed. Checking logs..."
    sudo docker compose logs --tail=30 web
fi

# --- 12. VERIFICATION ---
echo ""
echo "🔍 Running post-deployment checks..."
echo "-----------------------------------"

# Check containers
echo "📦 Container Status:"
sudo docker compose ps

echo ""
echo "💾 Database Status:"
if sudo docker compose exec -T web test -f /app/data/redshield.db; then
    sudo docker compose exec -T web ls -lh /app/data/redshield.db
    echo "✅ Database file exists"
else
    echo "❌ Database file not found"
fi

echo ""
echo "🌐 Nginx Status:"
sudo systemctl status nginx --no-pager | grep Active
