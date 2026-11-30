import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from matplotlib import font_manager as fm
import glob
for f in glob.glob("/usr/share/fonts/truetype/sand-box/google/Poppins/Poppins-*.ttf"):
    try: fm.fontManager.addfont(f)
    except Exception: pass
plt.rcParams["font.family"] = ["Poppins", "DejaVu Sans"]
NAVY="#1B2A4A"
from matplotlib.font_manager import FontProperties
G="/usr/share/fonts/truetype/sand-box/google/Poppins/"
B=FontProperties(fname=G+"Poppins-Bold.ttf"); R=FontProperties(fname=G+"Poppins-Regular.ttf"); I=FontProperties(fname=G+"Poppins-Italic.ttf")
cards=[("24,02,579","financial-fraud complaints\non NCRP in 2025","#D64545","#FBE3E3"),
       ("₹22,495 Cr","reported losses\nin 2025","#E8A317","#FDF1D6"),
       ("₹8,189 Cr+","saved via CFCFRMS / 1930\n(23.61 lakh complaints,\nto 31 Dec 2025)","#2E9E5B","#E2F4E8")]
fig=plt.figure(figsize=(12,4.1),dpi=220); ax=fig.add_axes([0,0,1,1]); ax.set_xlim(0,12); ax.set_ylim(0,4.1); ax.axis("off")
ax.text(0.35,3.68,"India's fraud problem in 2025 — and why reporting fast matters",fontsize=17,fontproperties=B,color=NAVY)
for i,(big,small,edge,fill) in enumerate(cards):
    x=0.35+i*3.85
    ax.add_patch(FancyBboxPatch((x,0.55),3.55,2.75,boxstyle="round,pad=0.02,rounding_size=0.18",fc=fill,ec=edge,lw=2.5))
    ax.add_patch(FancyBboxPatch((x,3.12),3.55,0.18,boxstyle="square,pad=0",fc=edge,ec=edge))
    ax.text(x+1.775,2.35,big,ha="center",va="center",fontsize=30,fontproperties=B,color=edge if i!=1 else "#B07A00")
    ax.text(x+1.775,1.25,small,ha="center",va="center",fontsize=12.5,fontproperties=R,color=NAVY,linespacing=1.35)
ax.text(0.35,0.18,"Source: Press Information Bureau, 11 Feb 2026 (PRID 2226441), MHA / I4C reply in Rajya Sabha.",fontsize=10,fontproperties=I,color="#5B6577")
fig.savefig("10-stats-2025.png",facecolor="white")
