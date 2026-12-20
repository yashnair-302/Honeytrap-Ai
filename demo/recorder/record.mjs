// Records one scene of the demo video from the live site, as demo/clips/<scene>.webm.
// Run: node demo/recorder/record.mjs <scene>
import { chromium } from 'playwright';
import { mkdirSync, readdirSync, renameSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = 'https://dashboard.3-24-2-120.nip.io';
const DECOY = 'https://www.3-24-2-120.nip.io';
const HERE = dirname(fileURLToPath(import.meta.url));
const CLIPS = join(HERE, '..', 'clips');
const SIZE = { width: 1280, height: 720 };

// A visible pointer: headless recordings show none, and clicks would look like jumps.
const POINTER = `
addEventListener('DOMContentLoaded', () => {
  const dot = document.createElement('div');
  dot.style.cssText = 'position:fixed;z-index:2147483647;left:0;top:0;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;background:rgba(245,179,1,.55);border:2px solid #fff;pointer-events:none;transition:transform .12s;display:none';
  document.body.appendChild(dot);
  addEventListener('mousemove', (e) => { dot.style.display = 'block'; dot.style.left = e.clientX + 'px'; dot.style.top = e.clientY + 'px'; }, true);
  addEventListener('mousedown', () => (dot.style.transform = 'scale(.7)'), true);
  addEventListener('mouseup', () => (dot.style.transform = 'scale(1)'), true);
});`;

const pause = (ms) => new Promise((r) => setTimeout(r, ms));
let pointer = { x: 640, y: 360 };

async function moveTo(page, locator) {
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  await page.mouse.move(x, y, { steps: 25 });
  pointer = { x, y };
  await pause(300);
}

async function click(page, locator) {
  await moveTo(page, locator);
  await locator.click();
  await pause(600);
}

async function scroll(page, pixels, ms = 2500) {
  const steps = Math.max(1, Math.round(ms / 40));
  await page.mouse.move(pointer.x, pointer.y);
  for (let i = 0; i < steps; i++) {
    await page.mouse.wheel(0, pixels / steps);
    await pause(40);
  }
  await pause(400);
}

async function show(page, path, wait = 2500) {
  await page.goto(/^(https?|file):/.test(path) ? path : SITE + path, { waitUntil: 'networkidle', timeout: 8000 }).catch(() => undefined);
  await pause(wait);
}

const juice = (page) => page.getByRole('link', { name: /juice-shop/ }).first();

const SCENES = {
  async overview(page) {
    await show(page, '/', 3500);
    await scroll(page, 500, 3000);
    await pause(1500);
    await scroll(page, -500, 1500);
    await pause(1000);
  },
  async connect(page) {
    await show(page, '/applications', 2500);
    await click(page, page.getByRole('button', { name: 'Connect GitHub' }));
    const field = page.getByPlaceholder('owner/name');
    await click(page, field);
    await field.pressSequentially('juice-shop/juice-shop', { delay: 70 });
    await pause(500);
    await click(page, page.getByRole('checkbox'));
    await click(page, page.getByRole('button', { name: 'Connect repository' }));
    await page.waitForURL(/applications\/app_/, { timeout: 30_000 });
    await pause(2500);
    await click(page, page.getByRole('button', { name: 'Run the complete demo' }));
    await pause(9000);
  },
  async blueprint(page) {
    await show(page, '/applications', 1500);
    await click(page, juice(page));
    await pause(3000);
    await scroll(page, 560, 2500);
    await pause(1500);
    for (const tab of ['API', 'Dependencies', 'Summary']) {
      await click(page, page.getByRole('tab', { name: tab }).or(page.getByRole('button', { name: tab, exact: true })).first());
      await pause(1800);
    }
  },
  async twins(page) {
    await show(page, '/twins', 3000);
    await scroll(page, 400, 2500);
    await pause(1500);
    await show(page, DECOY + '/', 4000);
    const dismiss = page.locator('button:has-text("Dismiss")').first();
    await dismiss.waitFor({ timeout: 8000 }).then(() => click(page, dismiss), () => undefined);
    await pause(1000);
    await scroll(page, 500, 2500);
    await pause(1500);
  },
  async attack(page) {
    await show(page, '/monitoring', 2500);
    const row = page.getByText('Inject SQL into the search').locator('xpath=ancestor::*[.//button][1]');
    await moveTo(page, row);
    await click(page, row.getByRole('button', { name: 'Run' }));
    await pause(2500);
    await scroll(page, 520, 2500);
    await pause(3500);
  },
  async investigation(page) {
    await show(page, '/monitoring', 500);
    const id = await page.evaluate(async () => {
      const list = await (await fetch('/api/investigations')).json();
      return list.find((i) => /SQL/i.test(JSON.stringify(i)) && /CONFIRMED/i.test(JSON.stringify(i)))?.id ?? list.find((i) => /SQL/i.test(JSON.stringify(i)))?.id;
    });
    await show(page, `/investigations/${id}`, 3500);
    await scroll(page, 650, 3000);
    await pause(2000);
    await scroll(page, 650, 3000);
    await pause(2500);
    await scroll(page, 650, 3000);
    await pause(2000);
  },
  async agents(page) {
    await show(page, '/agents', 3000);
    await scroll(page, 400, 2500);
    await pause(1500);
    await show(page, '/intelligence', 3000);
    await scroll(page, 400, 2500);
    await pause(1500);
  },
  async fix(page) {
    await show(page, '/remediation', 3000);
    await scroll(page, 600, 2500);
    await pause(1500);
    await scroll(page, 480, 2500);
    await pause(3000);
    await show(page, '/verification', 4000);
    await scroll(page, 250, 1500);
    await pause(3000);
  },
  async decide(page) {
    await show(page, '/remediation', 2500);
    const approve = page.getByRole('button', { name: 'Approve patch' });
    if (await approve.isVisible().catch(() => false)) await click(page, approve);
    await pause(1500);
    await moveTo(page, page.getByRole('link', { name: /Patch file/ }));
    await pause(1000);
    await moveTo(page, page.getByRole('link', { name: /Report/ }));
    await pause(1000);
    await show(page, '/settings', 2500);
    await moveTo(page, page.getByRole('button', { name: 'Sign in to GitHub' }));
    await pause(2500);
  },
  async learning(page) {
    await show(page, '/vulnerabilities', 3000);
    await show(page, '/audit', 3000);
    await scroll(page, 400, 2000);
    await show(page, '/evolution', 3000);
    await scroll(page, 450, 2500);
    await pause(1500);
  },
  // The tech stack, then AWS, timed to the 50-second narration of the last scene.
  async stack(page) {
    await show(page, 'file:///' + join(HERE, 'stack.html').replaceAll('\\', '/'), 51000);
  },
  async architecture(page) {
    await show(page, 'file:///' + join(HERE, 'architecture.html').replaceAll('\\', '/'), 19000);
  },
};

const name = process.argv[2];
if (!SCENES[name]) throw new Error(`Scenes: ${Object.keys(SCENES).join(', ')}`);
mkdirSync(CLIPS, { recursive: true });
const raw = join(CLIPS, `raw-${name}`);
rmSync(raw, { recursive: true, force: true });
const browser = await chromium.launch();
const context = await browser.newContext({ viewport: SIZE, recordVideo: { dir: raw, size: SIZE }, colorScheme: 'dark' });
await context.addInitScript(POINTER);
const page = await context.newPage();
try {
  await SCENES[name](page);
} finally {
  await context.close();
  await browser.close();
}
const [file] = readdirSync(raw);
renameSync(join(raw, file), join(CLIPS, `${name}.webm`));
rmSync(raw, { recursive: true, force: true });
console.log(`recorded ${name}`);
