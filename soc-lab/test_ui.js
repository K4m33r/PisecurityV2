const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const html=fs.readFileSync('PiCanary.html','utf8');
const els=Object.fromEntries([...html.matchAll(/id="(\w+)"/g)].map(m=>[m[1],{}]));
els.threshold.value=3;
let tick;
vm.runInNewContext(html.split('<script>')[1].split('</script>')[0],{document:{documentElement:{},getElementById:id=>els[id]},setInterval:f=>{tick=f;return 1},clearInterval:()=>{tick=null}});
assert.match(els.notice.innerHTML,/10:03:15/);
els.reset.onclick();els.play.onclick();
for(let i=0;i<5;i++)tick();
assert.equal(els.notice.className,'');
tick();assert.equal(els.notice.className,'hot');
els.play.onclick();assert.equal(tick,null);
els.step.onclick();assert.equal(els.progress.textContent,'7 / 12');
els.lang.onclick();assert.match(els.notice.innerHTML,/Latest alert/);
els.threshold.value=5;els.threshold.onchange();assert.equal(els.notice.className,'');
els.play.onclick();while(tick)tick();
assert.equal(els.notice.className,'');
els.threshold.value=2;els.threshold.onchange();assert.equal(els.rows.innerHTML.match(/class="warn"/g).length,3);
console.log('UI logic OK');
for(const [limit,expected] of [[2,3],[3,1],[4,1],[5,0]]){
 els.threshold.value=limit;
 els.threshold.onchange();
 assert.equal(els.chart.innerHTML.split('var(--o)').length-1,expected);
 assert.equal(els.chart.innerHTML.split('<em>').length-1,6);
}
els.lang.onclick();
assert.match(els.chartTitle.textContent,/başarısız/);
console.log('Chart and threshold tests OK');
