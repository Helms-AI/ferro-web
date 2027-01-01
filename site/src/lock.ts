/** Says what the chosen service needs. The pictures follow the choice by themselves, in CSS. */
export function startLock(): void {
  const form = document.querySelector<HTMLFormElement>('.choose');
  const needs = form?.querySelector('.needs');
  const why = form?.querySelector('.why');
  const how = form?.querySelector<HTMLAnchorElement>('.how');
  const id = form?.querySelector('.id');
  const screen = document.querySelector('.screen .service');
  if (!form || !needs || !why || !how || !id) return;
  const services = [...form.querySelectorAll<HTMLInputElement>('input[name=service]')];
  const show = (service: HTMLInputElement): void => {
    const { head = '', text = '', link = '', says = '' } = service.dataset;
    needs.textContent = head;
    why.textContent = text;
    how.textContent = says;
    how.href = link;
    id.textContent = service.value;
    // Two services don't sign in through a page, so the screen keeps the last one that does.
    const name = service.nextElementSibling?.textContent;
    if (screen && name && service.dataset['needs'] !== 'shut') screen.textContent = name;
  };
  for (const service of services) service.addEventListener('change', () => { show(service); });
  const chosen = services.find(service => service.checked);
  if (chosen) show(chosen);
}
