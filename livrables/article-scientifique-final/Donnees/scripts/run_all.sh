#!/bin/bash
# Redeploy the lab copy, then run matrix + ablation. Log: run_all.log (scratchpad)
S=/mnt/c/Users/Ahmed/AppData/Local/Temp/claude/s/605690867506/scratchpad/article
exec > >(tee -a $S/run_all.log) 2>&1
set -x
cp $S/matrix.py /tmp/matrix.py; cp $S/ablation.py /tmp/ablation.py
cd ~/bgp-shots/Projet-BGP
date -Is
./lab.sh destroy >/dev/null 2>&1; ./rpki/rpki.sh down >/dev/null 2>&1
./lab.sh deploy 2>&1 | tail -4
./rpki/rpki.sh up 2>&1 | tail -4
./lab.sh secure 2>&1 | tail -2
python3 -m controller preconditions --rpki 2>&1 | tail -25
date -Is
python3 /tmp/matrix.py /tmp/matrix.json 3 && cp /tmp/matrix.json $S/matrix.json
date -Is
python3 /tmp/ablation.py /tmp/ablation.json 3 && cp /tmp/ablation.json $S/ablation.json
date -Is
echo ALL_DONE
