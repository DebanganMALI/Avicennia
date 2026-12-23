#!/usr/bin/env bash
# Removes both nftables baselines.
sudo nft delete table inet avicennia_bl 2>/dev/null || true
sudo nft delete table netdev avicennia_nd 2>/dev/null || true
echo "nftables baselines removed"
