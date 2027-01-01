type System = 'macos' | 'linux' | 'windows';

function visitorSystem(): System {
  const agent = navigator.userAgent;
  return /Windows/.test(agent) ? 'windows' : /Linux|X11|Android/.test(agent) ? 'linux' : 'macos';
}

/** In each `[data-install]`, opens the visitor's own system first. Radios named for the systems switch the `[data-system]` blocks. */
export function startInstall(): void {
  for (const box of document.querySelectorAll<HTMLElement>('[data-install]')) {
    const choices = [...box.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
    const show = (system: string): void => {
      for (const block of box.querySelectorAll<HTMLElement>('[data-system]')) block.hidden = block.dataset['system'] !== system;
    };
    for (const choice of choices) choice.addEventListener('change', () => show(choice.value));
    const first = choices.find(choice => choice.value === visitorSystem()) ?? choices[0];
    if (!first) continue;
    first.checked = true;
    show(first.value);
  }
}
