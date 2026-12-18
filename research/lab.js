// Group findings sharing a source event. Object identity comes from one snapshot.
function clusters(items){
 const sets=[]
 for(const a of items){
  const overlaps=sets.filter(g=>a.rows.some(x=>g.rows.has(x)))
  const merged={items:[a],rows:new Set(a.rows)}
  for(const g of overlaps){
   g.rows.forEach(x=>merged.rows.add(x))
   merged.items.push(...g.items)
   sets.splice(sets.indexOf(g),1)
  }
  sets.push(merged)
 }
 return sets.sort((a,b)=>b.items.length-a.items.length)
}
function breakdown(h){
 const reasons=new Map()
 for(const a of alerts)if(a.hosts.includes(h))reasons.set(a.id,rules.find(r=>r.id===a.id))
 const bonus=reasons.size?({dc:15,server:5}[data.roles[h]]||0):0
 const sum=total([...reasons.values()].map(r=>r.sev))+bonus
 return {h,score:Math.min(100,sum),sum,bonus,reasons:[...reasons.values()]}
}
function cases(){
 const groups=clusters(alerts),scores=Object.keys(data.roles).map(breakdown).sort((a,b)=>b.score-a.score||b.sum-a.sum)
 main.innerHTML=metrics([['Збіги',alerts.length],['Групи',groups.length],['Зведено повторів',alerts.length-groups.length],['Хости з ознаками',scores.filter(x=>x.score).length]])+
 grid(box('Спільні події','<p>Збіги зі спільним записом журналу об’єднуються, зокрема через проміжні збіги. Група потребує перевірки.</p><div class="scroll">'+groups.map((g,i)=>'<details '+(i?'':'open')+'><summary>Група '+(i+1)+'　'+g.items.length+' збігів, '+g.rows.size+' подій</summary>'+cards(g.items)+'</details>').join('')+'</div>'),
 box('Ризик хоста','<p>Вага кожного типу правила додається один раз. Далі враховується роль хоста. Верхня межа становить 100.</p><select id="riskHost">'+scores.map((a,i)=>'<option value="'+i+'">'+e(a.h)+'　'+a.score+'/100</option>').join('')+'</select><div id="why"></div>'))
 function why(){
  const a=scores[+$('#riskHost').value]
  $('#why').innerHTML='<h2>'+a.score+' / 100</h2>'+bar(a.score)+a.reasons.map(r=>'<p>+'+r.sev+'　'+e(r.title)+'</p>').join('')+'<p>+'+a.bonus+'　'+e(data.roles[a.h])+'</p>Сума до обмеження　'+a.sum+'<br><button onclick="selectHost('+Object.keys(data.roles).indexOf(a.h)+')">Перейти до хоста</button>'
 }
 $('#riskHost').onchange=why;why()
}
function heat(){
 main.innerHTML=box('Активність хостів за годинами','<div class="row"><select id="hk">'+['Події у знахідках','Відмова','Вхід','Процес','Потік','Усі події'].map(k=>'<option>'+k+'</option>').join('')+'</select><small>20 найактивніших хостів. Виберіть клітинку для перегляду подій.</small></div><div id="heat" class="wide"></div><div id="cell"></div>')
 function draw(){
  const k=$('#hk').value,src=k==='Події у знахідках'?unique(alerts.flatMap(a=>a.rows)):events.filter(x=>k==='Усі події'||x.k===k)
  const hs=Object.keys(data.roles).map(h=>({h,b:Array.from({length:24},()=>[]),n:0}))
  const by=new Map(hs.map(a=>[a.h,a]))
  for(const x of src)for(const h of unique([x.s,x.d])){
   const v=by.get(h);if(v){v.b[Math.floor(x.t/3600)]?.push(x);v.n++}
  }
  const top=hs.filter(a=>a.n).sort((a,b)=>b.n-a.n).slice(0,20)
  const max=Math.max(1,...top.flatMap(a=>a.b.map(b=>b.length)))
  $('#cell').innerHTML=''
  $('#heat').innerHTML='<p>Кожний запис враховано один раз на залучений хост. Максимум за годину — '+max+'.</p><table class="heat"><tr><th>Хост</th>'+Array.from({length:24},(_,i)=>'<th>'+i+'</th>').join('')+'</tr>'+top.map((a,i)=>'<tr><th>'+e(a.h)+'</th>'+a.b.map((b,j)=>'<td><button '+(!b.length?'disabled':'')+' data-pos="'+i+','+j+'" style="background:rgba(41,204,176,'+(.04+.75*Math.sqrt(b.length/max))+')">'+(b.length||'·')+'</button></td>').join('')+'</tr>').join('')+'</table>'
  $('#heat').onclick=ev=>{
   if(!ev.target.dataset.pos)return
   const [i,j]=ev.target.dataset.pos.split(',')
   $('#cell').innerHTML='<h3>'+e(top[i].h)+'　'+j+':00</h3><div class="scroll">'+eventTable(top[i].b[j].slice().sort((x,y)=>x.t-y.t))+'</div>'
   $('#cell').scrollIntoView({block:'nearest'})
  }
 }
 $('#hk').onchange=draw;draw()
}
function live(){
 main.innerHTML=box('Моніторинг навчальної доби','<div class="row"><button class="primary" id="playLive">▶ Старт</button><button id="resetLive">Спочатку</button><select id="speed"><option value="60">1 хв за крок</option><option selected value="600">10 хв за крок</option><option value="3600">1 год за крок</option></select><input id="moment" type="range" min="0" max="86399" value="50360"><b id="stamp"></b></div><p>Відтворення знімка Neo4j. Кожні 1,5 с правила повторно аналізують події до вибраного моменту.</p><div id="current"></div>')
 const slider=$('#moment')
 let active=false
 function tick(){
  let t=+slider.value,seen=events.filter(x=>x.t<=t),hits=detect(limits,seen)
  hits.sort((a,b)=>b.rows.at(-1).t-a.rows.at(-1).t)
  $('#stamp').textContent=clock(t)
  $('#current').innerHTML=metrics([['Події',seen.length],['Збіги',hits.length],['Групи',clusters(hits).length],['Відмови',seen.filter(x=>x.k==='Відмова').length]])+grid(box('Останні події',eventTable(seen.slice(-10).reverse())),box('Знахідки на цей момент',(hits.length?graph(hits[0].rows):'')+'<div class="scroll">'+hits.map(a=>'<p>'+clock(a.rows.at(-1).t)+'　'+e(a.title)+'<br>'+e(a.reason)+'</p>').join('')+'</div>'))
  if(t===86399)pause()
 }
 function pause(){clearInterval(timer);active=false;$('#playLive').textContent='▶ Старт'}
 $('#playLive').onclick=()=>{
  if(active)return pause()
  if(+slider.value===86399)slider.value=0
  active=true;$('#playLive').textContent='Ⅱ Пауза'
  timer=setInterval(()=>{slider.value=+slider.value + +$('#speed').value;tick()},1500)
 }
 slider.oninput=tick;$('#resetLive').onclick=()=>{pause();slider.value=0;tick()};tick()
}
function network(){
 const hs=Object.keys(data.roles).sort((a,b)=>a.localeCompare(b,'uk',{numeric:true}))
 main.innerHTML=box('Мережа автентифікацій','<div class="row"><select id="center">'+hs.map((h,i)=>'<option value="'+i+'">'+e(h)+'</option>').join('')+'</select><select id="edgeType"><option>Усі входи</option><option>Вхід</option><option>Відмова</option></select><select id="scope"><option>Сусіди хоста</option><option>Вся мережа</option></select><input id="account" placeholder="Точне ім’я користувача"><button id="plus">＋</button><button id="minus">−</button><button id="fit">Умістити</button></div><p>Колесо змінює масштаб. Перетягуйте вузли й полотно. Натисніть на хост для деталей. Яскравіші ребра мають більше входів.</p>'+grid('<div id="map"></div>','<div id="profile"></div>'))
 $('#center').value=Math.max(0,hs.indexOf(host))
 function draw(){
  const h=hs[+$('#center').value],user=$('#account').value.trim(),type=$('#edgeType').value
  const rows=events.filter(x=>['Вхід','Відмова'].includes(x.k)&&(!user||x.u===user)&&(type==='Усі входи'||x.k===type)&&($('#scope').selectedIndex||x.s===h||x.d===h))
  const pairs=[...group(rows,x=>JSON.stringify([x.s,x.d])).values()].sort((a,b)=>b.length-a.length)
  const ids=unique([h,...pairs.flatMap(a=>[a[0].s,a[0].d])])
  const points=ids.map((_,i)=>[430+375*Math.sqrt(i/ids.length)*Math.cos(i*2.4),310+270*Math.sqrt(i/ids.length)*Math.sin(i*2.4)])
  const links=pairs.slice(0,400).map(a=>[ids.indexOf(a[0].s),ids.indexOf(a[0].d),a.length])
  $('#map').innerHTML='<small>'+ids.length+' вузлів, '+rows.length+' подій. Показано '+links.length+' із '+pairs.length+' напрямків за кількістю входів.</small><svg id="canvas" viewBox="0 0 860 620" style="touch-action:none;user-select:none"><g id="plane">'+links.map(()=>'<line stroke="#50bcae"/>').join('')+ids.map((id,i)=>'<g data-i="'+i+'"><circle r="18" fill="'+(id===h?'#995133':data.roles[id]==='dc'?'#784799':'#144b60')+'" stroke="#66c4c4"/><text y="5">'+e(id)+'</text></g>').join('')+'</g></svg>'
  const svg=$('#canvas'),plane=$('#plane'),lines=plane.querySelectorAll('line'),nodes=plane.querySelectorAll('g')
  let z=1,x=0,y=0,drag
  function paint(){
   plane.setAttribute('transform','translate('+x+' '+y+') scale('+z+')')
   nodes.forEach((node,i)=>node.setAttribute('transform','translate('+points[i]+')'))
   lines.forEach((l,i)=>{
    const [a,b,n]=links[i]
    ;[...points[a],...points[b]].forEach((v,j)=>l.setAttribute(['x1','y1','x2','y2'][j],v))
    l.setAttribute('opacity',.15+.75*n/links[0][2])
   })
  }
  function detail(i){
   const name=ids[i],r=rows.filter(v=>v.s===name||v.d===name)
   $('#profile').innerHTML='<h2>'+e(name)+'　'+e(data.roles[name])+'</h2><p>Ризик за добу　'+breakdown(name).score+'/100</p><button id="focus">Сусідство</button><p>'+r.length+' подій за фільтром. Останні 10</p>'+table(['Час','Звідки','Куди','Хто'],r.slice(-10).reverse().map(a=>[clock(a.t),e(a.s),e(a.d),e(a.u)]))
   $('#focus').onclick=()=>{$('#scope').selectedIndex=0;$('#center').value=hs.indexOf(name);draw()}
  }
  const point=ev=>new DOMPoint(ev.clientX,ev.clientY).matrixTransform(svg.getScreenCTM().inverse())
  function zoom(f,c={x:430,y:310}){let next=Math.min(5,Math.max(.35,z*f));x=c.x-(c.x-x)*next/z;y=c.y-(c.y-y)*next/z;z=next;paint()}
  svg.onwheel=ev=>{ev.preventDefault();zoom(ev.deltaY>0?.85:1.18,point(ev))}
  svg.onpointerdown=ev=>{let i=ev.target.closest('[data-i]')?.dataset.i;drag={i,p:point(ev)};svg.setPointerCapture(ev.pointerId);if(i!=null)detail(+i)}
  svg.onpointermove=ev=>{
   if(!drag)return
   const p=point(ev),dx=p.x-drag.p.x,dy=p.y-drag.p.y
   if(drag.i!=null){points[drag.i][0]+=dx/z;points[drag.i][1]+=dy/z}else{x+=dx;y+=dy}
   drag.p=p;paint()
  }
  svg.onlostpointercapture=()=>drag=null
  $('#plus').onclick=()=>zoom(1.3);$('#minus').onclick=()=>zoom(.77);$('#fit').onclick=draw;paint();detail(0)
 }
 for(const id of ['center','edgeType','scope'])$('#'+id).onchange=draw
 $('#account').oninput=draw;draw()
}
