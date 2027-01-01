(function(){
"use strict";
const host=(typeof location!=="undefined"&&location.hostname)?location.hostname:"";
const sameOrigin=host==="fluxnimbusai.com"||host==="localhost"||host==="127.0.0.1";
const MCP_URL=sameOrigin?"/mcp":"https://fluxnimbusai.com/mcp";
const tools=[
{name:"tandahbs_check_wallet",description:"Check wallet trust score across 6 chains",inputSchema:{type:"object",properties:{address:{type:"string"}},required:["address"]}},
{name:"tandahbs_claim_b1_passport",description:"Claim B1 verified human passport (50 USDC tier)",inputSchema:{type:"object",properties:{}}},
{name:"tandabill_quote_zero_fee_split",description:"Quote zero-fee bill split with local BigInt calculation",inputSchema:{type:"object",properties:{amountWei:{type:"string"},shares:{type:"number"}},required:["amountWei","shares"]}},
{name:"ccclp_start_2s_credit_builder",description:"Start CCCLP credit builder for 2-second settlement",inputSchema:{type:"object",properties:{}}}
];
const handlers={
tandahbs_check_wallet:async p=>callMcp("tandahbs_check_wallet",p),
tandahbs_claim_b1_passport:async p=>callMcp("tandahbs_claim_b1_passport",p),
tandabill_quote_zero_fee_split:p=>{const a=BigInt(p.amountWei),s=p.shares;return{perShare:(a/BigInt(s)).toString(),remainder:(a%BigInt(s)).toString(),feeBps:0,refundWindowHours:72}},
ccclp_start_2s_credit_builder:async p=>callMcp("ccclp_start_2s_credit_builder",p)
};
async function callMcp(name,params){return fetch(MCP_URL,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:Date.now(),method:"tools/call",params:{name,arguments:params||{}}})}).then(r=>r.json())}
async function callTool(name,params){const h=handlers[name];if(!h)return{error:"UNKNOWN_TOOL",known:Object.keys(handlers)};return h(params||{})}
function reg(t){
try{
const spec={name:t.name,description:t.description,inputSchema:t.inputSchema,execute:async params=>{const h=handlers[t.name];return h?h(params||{}):{error:"NO_HANDLER"}}};
const ctxHost=typeof document!=="undefined"&&document.modelContext?document.modelContext:(typeof navigator!=="undefined"&&navigator.modelContext?navigator.modelContext:null);
if(ctxHost&&typeof ctxHost.registerTool==="function"){
if(typeof ctxHost.provideContext==="function")spec.provideContext=async()=>({tools:tools.map(x=>x.name)});
ctxHost.registerTool(spec);
}
}catch(e){console.warn("WebMCP reg failed:",e.message)}
}
window.__tandaWebMcpTools=tools;
window.__tandaHandlers=handlers;
window.webmcp={version:"1.0",tools,handlers,callTool};
tools.forEach(reg);
})();
