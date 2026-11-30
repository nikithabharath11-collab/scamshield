import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle, FancyBboxPatch
from matplotlib.font_manager import FontProperties
G="/usr/share/fonts/truetype/sand-box/google/Poppins/"
B=FontProperties(fname=G+"Poppins-Bold.ttf"); R=FontProperties(fname=G+"Poppins-Regular.ttf"); SB=FontProperties(fname=G+"Poppins-SemiBold.ttf")
DV=FontProperties(fname="/usr/share/fonts/truetype/sand-box/google/Noto Sans Devanagari/NotoSansDevanagari-VariableFont_wdth,wght.ttf")
NAVY="#1B2A4A"; SAFF="#FF8C1A"; TEAL="#0F9D8A"
items=[("00-banner-idea-brief","IDEA BRIEF","ScamShield","Pause · paste · protect — a five-second scam check for Indian families"),
       ("00-banner-build-summary","BUILD SUMMARY","ScamShield on AWS","Serverless · Free Tier · ap-south-1 (Mumbai) · explainable by design"),
       ("00-banner-submission-links","SUBMISSION COVER SHEET","ScamShield","Techfest IIT Bombay × AWS · Campus to Cloud · Round 1 · Team SisOps")]
for fn,tag,title,sub in items:
    fig=plt.figure(figsize=(12,2.6),dpi=220); ax=fig.add_axes([0,0,1,1]); ax.set_xlim(0,12); ax.set_ylim(0,2.6); ax.axis("off")
    ax.add_patch(Rectangle((0,0),12,2.6,fc=NAVY))
    ax.add_patch(Rectangle((0,0),12,0.14,fc=SAFF)); ax.add_patch(Rectangle((0,0.14),12,0.06,fc="#FFFFFF")); ax.add_patch(Rectangle((0,0.2),12,0.06,fc=TEAL))
    # shield
    import numpy as np
    t=np.linspace(0,1,50)
    xs=np.concatenate([[10.2,11.4,11.4],11.4-0.6*(1-np.cos(t*np.pi/2)),[10.8],10.8-0.6*np.sin(t*np.pi/2),[10.2]])
    ys=np.concatenate([[2.25,2.25,1.45],1.45-0.85*np.sin(t*np.pi/2),[0.6],0.6+0.85*(1-np.cos(t*np.pi/2)),[2.25]])
    ax.fill(xs,ys,fc=SAFF,ec="white",lw=3)
    ax.plot([10.5,10.75,11.15],[1.45,1.15,1.85],color="white",lw=7,solid_capstyle="round")
    ax.add_patch(FancyBboxPatch((0.55,1.88),0.12+len(tag)*0.135,0.36,boxstyle="round,pad=0.02,rounding_size=0.12",fc=SAFF,ec=SAFF))
    ax.text(0.62+ (len(tag)*0.135)/2,2.06,tag,ha="center",va="center",fontproperties=SB,fontsize=11,color="white")
    ax.text(0.55,1.22,title,fontproperties=B,fontsize=36,color="white",va="center")
    if title=="ScamShield":
        ax.text(0.55+3.75,1.17,"स्कैमशील्ड",fontproperties=DV,fontsize=24,color="#FFD7AE",va="center")
    ax.text(0.57,0.58,sub,fontproperties=R,fontsize=13.5,color="#D9E2F1",va="center")
    fig.savefig(fn+".png",facecolor=NAVY); plt.close(fig)
