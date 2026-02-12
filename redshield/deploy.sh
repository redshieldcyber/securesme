#!/bin/bash

# --- 1. CONFIGURATION (EDIT THESE WITH YOUR VALUES) ---
source /home/ubuntu/.env.secrets # Load sensitive variables from a separate file

echo "🚀 Starting RedShield Production Deployment..."
echo "📌 Branch: $GIT_BRANCH"
echo "🌐 Domain: $DOMAIN"

# --- 1.5. UPDATE CLOUDFLARE DNS FIRST ---
echo "☁️  Updating Cloudflare DNS with current server IP..."

# Get current public IP
CURRENT_IP=$(curl -s https://api.ipify.org)
echo "📍 Detected Server IP: $CURRENT_IP"

# Update Cloudflare DNS
update_cloudflare_dns() {
    local DOMAIN="$1"
    local CF_API_TOKEN="$2"
    local IP="$3"
    
    echo "🔍 Fetching Cloudflare Zone ID..."
    
    # Get Zone ID
    ZONE_RESPONSE=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=$DOMAIN" \
        -H "Authorization: Bearer $CF_API_TOKEN" \
        -H "Content-Type: application/json")
    
    ZONE_ID=$(echo "$ZONE_RESPONSE" | grep -Po '(?<="id":")[^"]*' | head -1)
    
    if [ -z "$ZONE_ID" ]; then
        echo "❌ Failed to get Zone ID. Check your Cloudflare API token."
        echo "Response: $ZONE_RESPONSE"
        return 1
    fi
    
    echo "✅ Zone ID: $ZONE_ID"
    echo "🔍 Fetching DNS Record ID for $DOMAIN..."
    
    # Get DNS Record ID for root domain
    RECORD_RESPONSE=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records?name=$DOMAIN&type=A" \
        -H "Authorization: Bearer $CF_API_TOKEN" \
        -H "Content-Type: application/json")
    
    RECORD_ID=$(echo "$RECORD_RESPONSE" | grep -Po '(?<="id":")[^"]*' | head -1)
    
    if [ -z "$RECORD_ID" ]; then
        echo "⚠️  No existing A record found. Creating new one..."
        
        # Create new A record
        CREATE_RESPONSE=$(curl -s -X POST "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records" \
            -H "Authorization: Bearer $CF_API_TOKEN" \
            -H "Content-Type: application/json" \
            --data "{\"type\":\"A\",\"name\":\"$DOMAIN\",\"content\":\"$IP\",\"ttl\":120,\"proxied\":true}")
        
        if echo "$CREATE_RESPONSE" | grep -q '"success":true'; then
            echo "✅ DNS A record created: $DOMAIN -> $IP"
            return 0
        else
            echo "❌ Failed to create DNS record"
            echo "Response: $CREATE_RESPONSE"
            return 1
        fi
    else
        echo "✅ Record ID: $RECORD_ID"
        echo "🔄 Updating DNS record..."
        
        # Update existing A record
        UPDATE_RESPONSE=$(curl -s -X PUT "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records/$RECORD_ID" \
            -H "Authorization: Bearer $CF_API_TOKEN" \
            -H "Content-Type: application/json" \
            --data "{\"type\":\"A\",\"name\":\"$DOMAIN\",\"content\":\"$IP\",\"ttl\":120,\"proxied\":true}")
        
        if echo "$UPDATE_RESPONSE" | grep -q '"success":true'; then
            echo "✅ DNS updated successfully: $DOMAIN -> $IP"
            return 0
        else
            echo "❌ DNS update failed"
            echo "Response: $UPDATE_RESPONSE"
            return 1
        fi
    fi
}

# Run the DNS update
if update_cloudflare_dns "$DOMAIN" "$CF_API_TOKEN" "$CURRENT_IP"; then
    echo "✅ Cloudflare DNS is now pointing to this server"
else
    echo "⚠️  Warning: DNS update failed. You may need to update manually."
    echo "   Go to Cloudflare Dashboard → DNS → Edit A record"
    echo "   Set it to: $CURRENT_IP"
    read -p "Continue anyway? (y/n) " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

echo ""
echo "⏳ Waiting 10 seconds for DNS to propagate..."
sleep 10

# --- 2. CLEANUP ---
echo "🧹 Cleaning up old containers and data..."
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

git clone https://$GH_USER:$GH_TOKEN@github.com/$GH_USER/$REPO_NAME.git
cd /home/ubuntu/$REPO_NAME || exit 1

git checkout $GIT_BRANCH
git pull origin $GIT_BRANCH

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
sudo chown -R 1000:1000 ./data
sudo chmod -R 755 ./data

# --- 7. ENV CONFIG ---
echo "⚙️  Creating environment configuration..."
cat <<EOF > .env
# Application Configuration
ADMIN_USER=$ADMIN_USER
ADMIN_PASS=$ADMIN_PASS
SECRET_KEY=$SECRET_KEY

# Redis Configuration
REDIS_URL=redis://:$REDIS_PASSWORD@broker:6379/0
REDIS_PASSWORD=$REDIS_PASSWORD

# Scanner Paths
NMAP_PATH=/usr/bin/nmap
NUCLEI_PATH=/usr/local/bin/nuclei
EOF

# --- 8. NGINX SETUP (UPDATED FOR CLOUDFLARE) ---
echo "🌐 Configuring Nginx for Cloudflare..."
sudo mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
sudo tee /etc/nginx/sites-available/redshield <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN www.$DOMAIN;
    
    client_max_body_size 10M;
    
    # Security headers
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        
        # WebSocket support
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        
        # Increased timeouts for Cloudflare
        proxy_connect_timeout 600s;
        proxy_send_timeout 600s;
        proxy_read_timeout 600s;
        send_timeout 600s;
        
        # Disable buffering for real-time logs
        proxy_buffering off;
    }
    
    # Health check
    location /health {
        access_log off;
        return 200 "healthy\n";
        add_header Content-Type text/plain;
    }
}
EOF

sudo ln -sf /etc/nginx/sites-available/redshield /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default

# Test nginx config
if sudo nginx -t; then
    sudo systemctl restart nginx
    echo "✅ Nginx configured successfully"
else
    echo "❌ Nginx configuration error!"
    exit 1
fi

# --- 9. CLOUDFLARE DDNS AUTOMATION (UPDATED) ---
echo "☁️  Setting up Cloudflare DDNS auto-update..."
mkdir -p ~/scripts

cat <<'DDNS_SCRIPT' > ~/scripts/ddns.sh
#!/bin/bash
DOMAIN="redshieldcyber.io"
CF_API_TOKEN="BRp**********"  # Replace with actual token

# Get current public IP
IP=$(curl -s https://api.ipify.org)

# Get Cloudflare Zone ID
ZONE_ID=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=$DOMAIN" \
    -H "Authorization: Bearer $CF_API_TOKEN" \
    -H "Content-Type: application/json" | grep -Po '(?<="id":")[^"]*' | head -1)

# Get DNS Record ID
RECORD_ID=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records?name=$DOMAIN&type=A" \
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
    echo "[$(date)] ❌ DNS update failed: $UPDATE_RESULT"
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

if ! sudo docker compose ps | grep -q "web.*running"; then
    echo "❌ Web container is not running!"
    sudo docker compose logs web
    exit 1
fi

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

echo ""
echo "🧪 Testing local connection..."
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost 2>/dev/null || echo "000")
if [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "302" ]; then
    echo "✅ Local test passed (HTTP $HTTP_CODE)"
else
    echo "⚠️  Local test returned HTTP $HTTP_CODE"
fi

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║              ✅ DEPLOYMENT COMPLETE!                     ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
echo "🌐 Your site should be accessible at:"
echo "   https://$DOMAIN"
echo ""
echo "⏰ DNS propagation: 2-10 minutes"
echo "📊 Check status: sudo docker compose logs -f web"
echo ""
echo "🔐 Admin Panel: http://$DOMAIN/admin/contacts"
echo "   Username: admin"
echo "   Password: Jbn_1234"
echo ""
