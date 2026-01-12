#!/bin/bash

# Define paths
VENV_PATH="/home/barry/venv/bin/activate"
APP_DIR="/opt/redshield"
cd $APP_DIR

echo "-------------------------------------------------------"
echo "🛡️  RedShield Cyber Platform - Master Startup"
echo "-------------------------------------------------------"

# 1. Start Redis Server (Only if not already running)
echo "[*] Checking Redis Server..."
if ! systemctl is-active --quiet redis; then
    echo "    -> Redis is down. Starting..."
    sudo systemctl start redis
else
    echo "    -> Redis is already online."
fi

# 2. Enter Virtual Environment
source $VENV_PATH

# 3. Start Celery Worker in the background
echo "[*] Starting Celery Worker..."
celery -A app.celery worker --loglevel=info > celery.log 2>&1 &
CELERY_PID=$!
echo "    -> Celery PID: $CELERY_PID"

# 4. Start Flask App
echo "[*] Starting Flask Backend..."
python3 app.py &
APP_PID=$!
echo "    -> App PID: $APP_PID"

echo "-------------------------------------------------------"
echo "✅ All systems online! Logs are being written to celery.log"
echo "Press [CTRL+C] to stop all services."
echo "-------------------------------------------------------"

# Function to handle shutdown
cleanup() {
    echo -e "\n[*] Shutting down RedShield..."
    kill $CELERY_PID
    kill $APP_PID
    echo "[✓] Services stopped."
    exit
}

# Trap the interruption signal (Ctrl+C)
trap cleanup SIGINT

# Wait for background processes
wait