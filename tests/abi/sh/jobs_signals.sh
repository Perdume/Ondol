# Background work, waiting, killing. Whether ash says "Terminated" depends on who notices first, hence 2>/dev/null.
sleep 0.2 & wait; echo $?; (exit 4) & wait $!; echo $?; { sleep 100 & kill $!; wait $!; echo $?; sleep 100 & kill -9 $!; wait $!; echo $?; } 2>/dev/null
(sleep 0.3; echo late) & echo early; wait; for i in 1 2 3 4 5; do (sleep 0.$i; echo $i) & done; wait; echo all
wait 999999; echo $?; kill 999999; echo $?; kill -0 $$; echo $?; kill -l 15; kill -l | wc -l
timeout 1 sleep 5; echo $?; timeout 5 true; echo $?; timeout -s KILL 1 sleep 5; echo $?; timeout 5 sh -c 'exit 8'; echo $?
sh -c 'trap "echo caught; exit" INT; kill -INT $$; sleep 1'; sh -c 'trap "" INT; kill -INT $$; echo ignored'
sh -c 'trap "echo child done" CHLD; sleep 0.1 & wait; echo end'; (sleep 100 & echo $! > pid; wait) & { sleep 0.3; kill $(cat pid); wait; echo "rc $?"; } 2>/dev/null
nohup sh -c 'echo under nohup' 2>/dev/null; nice -n 5 nice; nice; setsid sh -c 'echo own session' ; sleep 0.1
exec 3>&2 2>/dev/null; sleep 50 & p=$!; kill -STOP $p; sleep 0.1; cut -d' ' -f3 /proc/$p/stat; kill -CONT $p; sleep 0.1; cut -d' ' -f3 /proc/$p/stat; kill $p; wait $p; echo $?
sleep 60 & sleep 60 & killall sleep; wait; echo "killall $?"; sleep 61 & pgrep -f 'sleep 61' | wc -l; pkill -f 'sleep 61'; wait; echo done; exec 2>&3 3>&-
pidof nosuchprogram; echo $?; (trap 'echo sub got it; exit 6' USR1; while :; do sleep 0.1; done) & sleep 0.4; kill -USR1 $!; wait $!; echo $?
sh -c 'sleep 0.3 & exec sh -c "wait; echo exec keeps children"'; usleep 1000; echo $?
i=0; while [ $i -lt 60 ]; do /bin/busybox true || echo bad; i=$((i+1)); done; echo $i; i=0; while [ $i -lt 40 ]; do (exit $i); [ $? = $i ] || echo bad; i=$((i+1)); done; echo $i
