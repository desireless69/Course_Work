function qualityRows(){
 // The episode label is assigned before sampling the volume of failures.
 let seed=20261218
 const rand=n=>{seed=seed*16807%2147483647;return Math.floor(n*seed/2147483647)}
 const episodes=Array.from({length:200},(_,i)=>{
  const positive=i<50
  const n=positive?5+rand(26):rand(10)===0?8+rand(9):1+rand(6)
  const rows=Array.from({length:n},(_,j)=>({t:j*6,k:'Відмова',s:'a',d:'b',u:'test'+i}))
  return {positive,rows}
 })
 return [5,8,10,12,15,20,25,30].map(N=>{
  let tp=0,fp=0,fn=0,tn=0
  const sample=episodes.map(({positive,rows})=>{
   const hit=detect({...limits,bf:N},rows).some(a=>a.id==='bf')
   if(hit)positive?tp++:fp++
   else positive?fn++:tn++
   return {id:rows[0].u,positive,n:rows.length,hit}
  })
  const precision=tp/(tp+fp)||0,recall=tp/(tp+fn),f1=2*tp/(2*tp+fp+fn)
  return {N,tp,fp,fn,tn,precision,recall,f1,sample}
 })
}
function quality(){
 const r=qualityRows(),best=r.reduce((x,y)=>x.f1>=y.f1?x:y)
 main.innerHTML=box('Якість правила підбору пароля','<p>200 окремих синтетичних епізодів, з них 50 контрольних і 150 фонових. Мітки задано генератором до перевірки. Результат стосується лише цього правила й цих розподілів.</p>'+
 table(['Поріг','TP','FP','FN','TN','Precision','Recall','F1'],r.map(x=>[x.N,x.tp,x.fp,x.fn,x.tn,...[x.precision,x.recall,x.f1].map(n=>(100*n).toFixed(1)+' %'+bar(100*n))]))+
 '<p class="mint">Найвище F1 серед перевірених порогів за '+best.N+' відмов. TP і TN означають правильні рішення, FP — хибні тривоги, FN — пропуски.</p><button id="labelsExport">↓ Дані та мітки JSON</button>')
 $('#labelsExport').onclick=()=>download(r)
}
async function results(){
 main.innerHTML=box('Neo4j і PostgreSQL','<select id="dataset"><option value="compact">Відбір входів перед пошуком</option><option value="indexed">Індекс і переходи до 100 тис.</option><option value="measurements">Автоматичний план до 100 тис.</option></select><div id="bench"></div>')
 const node=$('#bench'), select=$('#dataset')
 let version=0
 async function show(){
  const run=select.value, request=++version
  node.textContent='Завантажую вимірювання…'
  try{
   const cached=typeof savedProtocols==='undefined'?null:savedProtocols[run]
   const d=cached?JSON.parse(cached):await api(run)
   if(!node.isConnected||request!==version)return
   if(!Array.isArray(d?.runs)||!d.runs.length)throw Error('У протоколі немає рядків')
   const kinds={fails:'Відмови',2:'2 переходи',3:'3 переходи',4:'4 переходи'}
   node.innerHTML='<p>Збережені вимірювання. Neo4j '+e(d.neo4j)+' та PostgreSQL '+e(d.postgres.split(' ')[0])+'. Час у мс, медіана 7 повторів після 2 прогрівів. Глибина задається точно для одного користувача. Смужки показують частку від більшого часу в рядку.</p>'+
    table(['Подій','Запит','Збіги','Neo4j, мс','PostgreSQL, мс',''],d.runs.map((a,i)=>[fmt(a.n),kinds[a.kind],a.count,...[a.neo_ms,a.pg_ms].map(v=>v.toFixed(3)+bar(100*v/Math.max(a.neo_ms,a.pg_ms))),'<button data-q="'+i+'">Запити й повтори</button>']))+
    '<div id="queries"></div><button id="raw">↓ Протокол JSON</button>'
   $('#raw').onclick=()=>download(d)
   node.querySelectorAll('[data-q]').forEach(b=>b.onclick=()=>{
    let a=d.runs[+b.dataset.q]
    $('#queries').innerHTML='<h3>'+fmt(a.n)+'　'+kinds[a.kind]+'</h3><pre>'+e(a.cypher)+'\n'+a.neo.join(', ')+' мс</pre><pre>'+e(a.sql)+'\n'+a.pg.join(', ')+' мс</pre>'
    $('#queries').scrollIntoView()
   })
  }catch(err){
   if(!node.isConnected||request!==version)return
   node.textContent='Не вдалося відкрити '+run+'.json. '+err.message+' '
   const retry=document.createElement('button')
   retry.textContent='Повторити';retry.onclick=show;node.append(retry)
  }
 }
 $('#dataset').onchange=show;show()
}
async function pdf(btn){
 const a=alerts[chosen]
 btn.disabled=true
 try{
  const r=await fetch('/api/pdf',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({incident:a,tasks,state:JSON.parse(localStorage.getItem(caseKey(a))||'null'),thresholds:Object.entries(names).map(([id,k])=>k+' '+limits[id]).join(', ')})})
  if(!r.ok)throw Error((await r.json()).error)
  const link=document.createElement('a')
  link.href=URL.createObjectURL(await r.blob());link.download='Graph-SOC-'+a.id+'.pdf';link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),3000)
 }catch(err){alert(err.message)}finally{btn.disabled=false}
}
function beforeAfter(before,after,dc,blocked){
 function one(p,title){
  const path=p.get(dc)
  return '<div><b>'+title+'　'+Math.max(0,p.size-1)+' хостів</b>'+(path?.length>1?graph(path.slice(1).map((d,i)=>({s:path[i],d}))):'<p>'+(path?'Джерело є контролером':'Немає шляху до DC')+'</p>')+'</div>'
 }
 return '<div class="compare">'+one(before,'До ізоляції')+one(after,'Після ізоляції')+'</div><p>Вузол у моделі　'+e(blocked||'не вибрано')+'　Втрачено досяжність　'+(Math.max(0,before.size-1)-Math.max(0,after.size-1))+'</p>'
}
