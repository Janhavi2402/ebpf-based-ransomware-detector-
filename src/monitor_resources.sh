#!/bin/bash
# Usage: ./monitor_resources.sh <PID> <INTERVAL_SEC> <DURATION_SEC>
PID=$1
INTERVAL=${2:-1}
DURATION=${3:-60}
LOG_DIR="../logs"
LOG_FILE="$LOG_DIR/resource_usage.csv"

mkdir -p "$LOG_DIR"
echo "timestamp,cpu_percent,mem_percent,rss_kb,vms_kb" > "$LOG_FILE"

echo "🔍 Monitoring PID $PID every $INTERVALs for $DURATIONs..."
END=$((SECONDS + DURATION))

while [ $SECONDS -lt $END ]; do
    if ps -p $PID > /dev/null; then
        # Use ps to capture CPU and memory
        METRICS=$(ps -p $PID -o %cpu,%mem,rss,vsz --no-headers)
        echo "$(date +'%Y-%m-%d %H:%M:%S'),$METRICS" >> "$LOG_FILE"
    else
        echo "$(date +'%Y-%m-%d %H:%M:%S'),process_exited" >> "$LOG_FILE"
        break
    fi
    sleep $INTERVAL
done

echo "✅ Data saved to $LOG_FILE"
