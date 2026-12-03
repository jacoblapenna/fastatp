// `npm run dev` only: the brand and theme the site gives these parts on
// fastatp.com, so they can be worked on alone. The build leaves this out.
import { theme } from '$theme';
import '$brand/tokens.css';
import '$brand/base.css';
import './islands.js';

theme.init();
