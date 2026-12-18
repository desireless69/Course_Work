from pathlib import Path
import sys, io
from html import escape
from datetime import datetime
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.runtime'))
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Table,TableStyle,Spacer

pdfmetrics.registerFont(TTFont('UA','/System/Library/Fonts/Supplemental/Arial.ttf'))
def render(obj):
    buf=io.BytesIO()
    doc=SimpleDocTemplate(buf,pagesize=A4,leftMargin=40,rightMargin=40,topMargin=45,bottomMargin=45,title='Graph SOC')
    def p(s,size=11,color='#14263B'):
        return Paragraph(escape(str(s)).replace('\n','<br/>'),ParagraphStyle('ua',fontName='UA',fontSize=size,leading=size*1.32,textColor=colors.HexColor(color),spaceAfter=5))
    a=obj['incident']
    out=[p('Graph SOC    /    '+datetime.now().strftime('%d.%m.%Y   %H:%M'),12,'#06745F'),
         p(a['title'],20),p(a['reason'],13),p(f"Оцінка правила з урахуванням ролі хоста   {a['score']} / 100"),
         p('Хости   '+', '.join(a['hosts'])),p('Пороги   '+obj['thresholds']),Spacer(1,10)]
    rows=[['Час','Подія','Користувач','Джерело','Ціль або процес','Деталі']]
    for x in a['rows']:
        t=x['t']
        rows.append([f'{t//3600:02}:{t//60%60:02}:{t%60:02}',x['k'],x.get('u',''),x['s'],x['d'],x.get('info','')])
    table=Table([[p(v,9) for v in row] for row in rows],colWidths=[58,64,74,71,135,110],repeatRows=1)
    table.setStyle(TableStyle([('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#EFF5F7')]),('BACKGROUND',(0,0),(-1,0),colors.HexColor('#BEE9E0')),('VALIGN',(0,0),(-1,-1),'TOP')]))
    out.extend([table,Spacer(1,15),p('Перевірка знахідки',15)])
    state=obj.get('state') or {}
    for i,task in enumerate(obj['tasks']):
        out.append(p(('Виконано' if i in state.get('done',[]) else 'Очікує')+'    '+task))
    out.extend([p('Висновок аналітика',15),p(state.get('note') or 'Висновок ще не внесено.'),p('Навчальні дані. Збіг за часом і хостом потребує перевірки.',10)])
    def footer(c,d):
        c.setFont('UA',9);c.drawRightString(550,22,'Graph SOC     '+str(d.page))
    doc.build(out,onFirstPage=footer,onLaterPages=footer)
    return buf.getvalue()
