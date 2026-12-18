#!/bin/bash
# Run every Book 2 lab in order and capture its output
set -e
cd "$(dirname "$0")/labs"
mkdir -p ../outputs
for s in ch01_maturity ch02_policy ch03_discovery ch04_kms ch05_pki ch06_secrets ch07_passkeys ch08_dataprot ch09_cloud_keys ch10_supply_chain ch11_agility ch12_pqc_programme ch13_incident ch14_evidence capstone_report; do
  python3 $s.py > ../outputs/$s.txt 2>&1 || { echo "FAILED $s"; cat ../outputs/$s.txt; exit 1; }
  echo "ok $s"
done
