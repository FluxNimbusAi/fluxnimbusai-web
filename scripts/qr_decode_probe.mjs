import { renderCardPng } from "../api/og.js";
import { PNG } from "pngjs";
import jsQR from "jsqr";
const png = await renderCardPng("DF1", 1200);
const im = PNG.sync.read(png);
const r = jsQR(new Uint8ClampedArray(im.data), im.width, im.height);
console.log("card QR decode:", r && r.data);
process.exit(r && r.data === "https://worldscan.org/address/0xc0901cfd785c31dcb7c4f93620f46ead11910222" ? 0 : 1);
