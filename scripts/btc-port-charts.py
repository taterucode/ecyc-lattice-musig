#!/usr/bin/env python3
"""Charts for the ECyc-SIS-on-Bitcoin report (charts.md compliant:
top/right spines deleted, dashed grid 20% opacity, legends outside via
bbox_to_anchor, value labels with collision handling, English labels)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.font_manager as fm
fm.fontManager.addfont('/usr/share/fonts/truetype/chinese/NotoSansSC-Regular.ttf')
fm.fontManager.addfont('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
import matplotlib.pyplot as plt
plt.rcParams['font.sans-serif'] = ['DejaVu Sans', 'Noto Sans SC']  # noqa
plt.rcParams['axes.unicode_minus'] = False

ACCENT = '#3095c8'
ACCENT_2 = '#b26145'
HEADER = '#3b535e'
ICON = '#457a94'
MUTED = '#7f8689'

# ------------------------------------------------------------- chart 1
# inputs per 4M-weight block by witness class (horizontal bars: long labels)
classes = ['P2TR key path\n(66 B witness)', 'compact hash-based\nclass (1 KB)',
           'mid hash-based\nclass (8 KB)', 'ECyc-SIS v3\n(12.4 KB)']
inputs = [6493, 2538, 457, 309]
colors_ = [ICON, ICON, ICON, ACCENT_2]

fig, ax = plt.subplots(figsize=(7.6, 3.4), constrained_layout=True)
bars = ax.barh(classes[::-1], inputs[::-1], color=colors_[::-1],
               height=0.58, edgecolor='none')
for b, v in zip(bars, inputs[::-1]):
    ax.text(b.get_width() + 90, b.get_y() + b.get_height() / 2,
            f'{v:,}', va='center', ha='left', fontsize=11, color=HEADER)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.spines['left'].set_visible(False)
ax.spines['bottom'].set_color(MUTED)
ax.tick_params(axis='y', length=0, labelsize=10.5, colors=HEADER)
ax.tick_params(axis='x', labelsize=9.5, colors=MUTED)
ax.grid(axis='x', linestyle='--', alpha=0.2, linewidth=0.5)
ax.set_axisbelow(True)
ax.set_xlim(0, 7400)
ax.set_xlabel('input migrations per block (4M weight)', fontsize=10,
              color=MUTED)
fig.savefig('/home/z/my-project/ecyc-sis/btc-port/chart_block_capacity.png',
            dpi=200)
plt.close(fig)

# ------------------------------------------------------------- chart 2
# days to migrate 90% of value vs average migrated-input size (log-log)
import numpy as np
per_day = 44496
target_btc = 18_110_745
xs = np.array([1, 10, 50, 100, 204, 500, 1000, 5000])
days = target_btc / (xs * per_day)
fig, ax = plt.subplots(figsize=(7.6, 3.6), constrained_layout=True)
ax.plot(xs, days, color=ACCENT, linewidth=2.5, solid_capstyle='round')
ax.fill_between(xs, days, 1e-1, color=ACCENT, alpha=0.10, linewidth=0)
ax.set_xscale('log')
ax.set_yscale('log')
# label first, last, and the two anchor points only (first/last/max/min rule)
anchors = {1: f'{days[0]:,.0f} d\n(UTXO-set average)',
           10: f'{days[1]:,.0f} d',
           204: '2 d  (claim threshold)',
           5000: f'{days[-1]:,.1f} d'}
for x, label in anchors.items():
    y = target_btc / (x * per_day)
    ax.plot([x], [y], 'o', ms=5, color=ACCENT_2, zorder=5)
    ax.annotate(label, (x, y), textcoords='offset points', xytext=(8, 8),
                fontsize=9, color=HEADER)
ax.axhline(2, color=ACCENT_2, linestyle='--', linewidth=1, alpha=0.55)
ax.text(1.05, 2.35, '"90% in a couple of days"', fontsize=9,
        color=ACCENT_2, alpha=0.9)
ax.axhline(365, color=MUTED, linestyle='--', linewidth=1, alpha=0.5)
ax.text(1.05, 415, 'one year', fontsize=8.5, color=MUTED)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.spines['left'].set_color(MUTED)
ax.spines['bottom'].set_color(MUTED)
ax.tick_params(labelsize=9.5, colors=MUTED)
ax.grid(linestyle='--', alpha=0.2, linewidth=0.5)
ax.set_axisbelow(True)
ax.set_xlabel('average value per migrated input (BTC)', fontsize=10,
              color=MUTED)
ax.set_ylabel('days to migrate 90% of value', fontsize=10, color=MUTED)
fig.savefig('/home/z/my-project/ecyc-sis/btc-port/chart_migration_days.png',
            dpi=200)
plt.close(fig)
print("charts written")
