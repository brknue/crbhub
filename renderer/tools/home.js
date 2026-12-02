'use strict';
registerTool({
  id: 'home',
  name: 'Menu',
  icon: '⌂',
  single: true,
  create(panel, api) {
    const byId = Object.fromEntries(window.NyxTools.map((t) => [t.id, t]));
    const sections = window.NyxCategories.map((cat) =>
      h('div', {},
        h('h2', {}, cat.name),
        h('div', { class: 'grid' },
          cat.ids.filter((id) => byId[id]).map((id) => {
            const t = byId[id];
            return h('button', { class: 'card', onclick: () => api.openTool(t.id) },
              h('div', { class: 'big' }, t.icon), h('b', {}, t.name), h('span', {}, t.desc));
          }))));
    panel.append(
      h('div', { class: 'scroll' },
        h('h1', {}, 'CrbHub'),
        h('p', { class: 'sub' }, 'Pick a tool. Each one opens in its own tab. Press ◉ My data (top right) in any tool to see everything that is publicly visible about you.'),
        ...sections,
        h('h2', {}, 'Shortcuts'),
        h('p', { class: 'note' }, 'Ctrl+T new browser tab · Ctrl+W close tab · Ctrl+Tab next tab · Ctrl+F find in page · Ctrl+L address bar · Ctrl +/− zoom · Ctrl+Shift+I My data panel')
      )
    );
    return {
      async exposure() {
        return [{
          title: 'About this panel',
          note: 'This panel shows what websites and online services can learn about you right now: your public IP, location, internet provider, and which protections are active. Open it inside the browser to also see the current site\'s cookies, trackers and your browser fingerprint.',
        }];
      },
    };
  },
});
