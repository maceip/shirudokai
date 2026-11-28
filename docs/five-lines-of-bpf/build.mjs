// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Renders the Mermaid sources of diagrams.mjs with beautiful-mermaid and
// writes the page with each <!--MERMAID:name--> marker replaced by its SVG.
//
//   npm ci --ignore-scripts && npm run build
import { readFileSync, writeFileSync } from 'node:fs';
import { renderMermaidSVG } from 'beautiful-mermaid';
import { diagrams } from './diagrams.mjs';

const opts = {
	bg: 'var(--d-bg)', fg: 'var(--d-fg)', line: 'var(--d-line)',
	accent: 'var(--d-accent)', muted: 'var(--d-muted)',
	surface: 'var(--d-surface)', border: 'var(--d-border)',
	font: 'Schibsted Grotesk', transparent: true, padding: 24,
	thoroughness: 5,
};

const svgs = {};
for (const [name, src] of Object.entries(diagrams)) {
	let svg = renderMermaidSVG(src, opts);
	svg = svg.replace(/@import url\([^)]*\);?/g, '');
	const m = svg.match(/<svg[^>]*\swidth="([\d.]+)"[^>]*\sheight="([\d.]+)"/);
	const w = Math.ceil(parseFloat(m[1]));
	svg = svg.replace(/(<svg[^>]*?)\swidth="[\d.]+"\s+height="[\d.]+"/,
		`$1 role="img" aria-labelledby="cap-${name}" data-w="${w}"`);
	svg = svg.replace(/style="--bg/, `style="max-width:${w}px;min-width:${Math.min(w, 560)}px;--bg`);
	svgs[name] = svg;
	console.log(name, w + 'px');
}

const tpl = readFileSync(process.argv[2], 'utf8');
const out = tpl.replace(/<!--MERMAID:(\w+)-->/g, (_, n) => {
	if (!svgs[n]) throw new Error('no diagram ' + n);
	return svgs[n];
});
writeFileSync(process.argv[3], out);
console.log('wrote', process.argv[3], out.length, 'bytes');
