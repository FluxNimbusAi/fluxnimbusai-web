(function(){
"use strict";
const tools=[
{name:"tandahbs_check_wallet",description:"Check wallet trust score across 6 chains",inputSchema:{type:"object",properties:{address:{type:"string"}},required:["address"]}},
{name:"tandahbs_claim_b1_passport",description:"Claim B1 verified human passport (50 USDC tier)",inputSchema:{type:"object",properties:{}}},
{name:"tandabill_quote_zero_fee_split",description:"Quote zero-fee bill split with local BigInt calculation",inputSchema:{type:"object",properties:{amountWei:{type:"string"},shares:{type:"number"}},required:["amountWei","shares"]}},
{name:"ccclp_start_2s_credit_builder",description:"Start CCCLP credit builder for 2-second settlement",inputSchema:{type:"object",properties:{}}}
];
window.__tandaWebMcpTools=tools;
function reg(t){try{if(document.modelContext&&document.modelContext.registerTool)document.modelContext.registerTool(t);else if(navigator.modelContext&&navigator.modelContext.registerTool)navigator.modelContext.registerTool(t)}catch(e){console.warn("WebMCP reg failed:",e.message)}}
tools.forEach(reg);
async function hCW(p){return fetch("https://fluxnimbusai.com/mcp",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:Date.now(),method:"tools/call",params:{name:"tandahbs_check_wallet",arguments:p}})}).then(r=>r.json())}
async function hCP(p){return fetch("https://fluxnimbusai.com/mcp",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:Date.now(),method:"tools/call",params:{name:"tandahbs_claim_b1_passport",arguments:p}})}).then(r=>r.json())}
function hQS(p){const a=BigInt(p.amountWei),s=p.shares;return{perShare:(a/BigInt(s)).toString(),remainder:(a%BigInt(s)).toString(),feeBps:0,refundWindowHours:72}}
async function hCB(p){return fetch("https://fluxnimbusai.com/mcp",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:Date.now(),method:"tools/call",params:{name:"ccclp_start_2s_credit_builder",arguments:p}})}).then(r=>r.json())}
window.__tandaHandlers={tandahbs_check_wallet:hCW,tandahbs_claim_b1_passport:hCP,tandabill_quote_zero_fee_split:hQS,ccclp_start_2s_credit_builder:hCB};
})();