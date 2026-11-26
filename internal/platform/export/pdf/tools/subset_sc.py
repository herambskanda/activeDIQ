import sys
sys.path.insert(0,'ft')
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools import subset
f=TTFont('dl/NotoSansSC.ttf')
print([ (a.axisTag,a.minValue,a.defaultValue,a.maxValue) for a in f['fvar'].axes])
cm=f.getBestCmap()
print('hangul',0xAC00 in cm, 'kana',0x3042 in cm, len(cm))
f=instancer.instantiateVariableFont(f,{'wght':400})
cps=set()
for hi in range(0xA1,0xF8):
    for lo in range(0xA1,0xFF):
        try: cps.add(ord(bytes([hi,lo]).decode('gb2312')))
        except: pass
def dec(codec,hi_r,lo_r):
    out=set()
    for hi in hi_r:
        for lo in lo_r:
            try: out.add(ord(bytes([hi,lo]).decode(codec)))
            except Exception: pass
    return out
b5=dec('big5',range(0xA4,0xC7),range(0x40,0xFF))
jis=dec('shift_jis',range(0x88,0xA0),range(0x40,0xFD))|dec('shift_jis',range(0xE0,0xEB),range(0x40,0xFD))
print('gb2312',len(cps),'big5',len(b5),'jis',len(jis))
cps|={c for c in b5|jis if 0x2E80<=c<=0x9FFF or 0xF900<=c<=0xFAFF}
for a,b in [(0x20,0x24F),(0x370,0x52F),(0x1100,0x11FF),(0x2000,0x206F),(0x2190,0x21FF),(0x2200,0x22FF),(0x2460,0x24FF),(0x25A0,0x25FF),(0x3000,0x30FF),(0x3130,0x318F),(0xAC00,0xD7A3),(0xFF00,0xFFEF)]:
    cps.update(range(a,b+1))
opt=subset.Options(); opt.layout_features=[]; opt.name_IDs=[0,1,2,3,4,5,6,13,14]; opt.notdef_outline=True; opt.hinting=False; opt.glyph_names=False; opt.legacy_kern=False; opt.drop_tables+=['GSUB','GPOS','GDEF','vmtx','vhea','VORG','BASE','DSIG','gasp','meta']
s=subset.Subsetter(opt); s.populate(unicodes=cps); s.subset(f)
f.save('NotoSansSC-Regular-subset.ttf')
