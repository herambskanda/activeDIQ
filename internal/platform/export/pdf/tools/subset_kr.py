import sys
sys.path.insert(0,'ft')
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools import subset
f=TTFont('dl/NotoSansKR.ttf')
print([ (a.axisTag,a.minValue,a.defaultValue,a.maxValue) for a in f['fvar'].axes])
f=instancer.instantiateVariableFont(f,{'wght':400})
cps=set()
for hi in range(0xB0,0xC9):
    for lo in range(0xA1,0xFF):
        try: cps.add(ord(bytes([hi,lo]).decode('euc-kr')))
        except: pass
print(len(cps))
cps.update(range(0x1100,0x11FF+1)); cps.update(range(0x3130,0x318F+1))
opt=subset.Options(); opt.layout_features=[]; opt.name_IDs=[0,1,2,3,4,5,6,13,14]; opt.notdef_outline=True; opt.hinting=False; opt.glyph_names=False; opt.legacy_kern=False; opt.drop_tables+=['GSUB','GPOS','GDEF','vmtx','vhea','VORG','BASE','DSIG','gasp','meta']
s=subset.Subsetter(opt); s.populate(unicodes=cps); s.subset(f)
f.save('NotoSansKR-Regular-subset.ttf')
