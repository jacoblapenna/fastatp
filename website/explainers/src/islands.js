// The live parts of the explainers. website/build.py writes each explainer
// page from its markdown and leaves <div data-live="name"> where a part goes,
// holding a line for a reader with no JavaScript; here each part takes its
// place. The page, its header and its styles are the site's, not this file's.
import { mount } from 'svelte';
import HashChain from './merkle-trees/HashChain.svelte';
import RollTree from './merkle-trees/RollTree.svelte';
import WalkTree from './merkle-trees/WalkTree.svelte';
import './live.css';

// `name` in <!-- @live name --> in the markdown -> the part that goes there.
export const parts = { 'hash-chain': HashChain, 'roll-tree': RollTree, 'walk-tree': WalkTree };

for (const target of document.querySelectorAll('[data-live]')) {
  const part = parts[target.dataset.live];
  if (!part) continue;
  target.replaceChildren();
  mount(part, { target });
}
