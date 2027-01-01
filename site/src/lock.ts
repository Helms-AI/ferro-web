/** Heats the pin of the chosen service, and says what that service needs. */
export function startLock(): void {
  const form = document.querySelector<HTMLFormElement>('.choose');
  const lock = document.querySelector<HTMLElement>('.lock');
  const needs = form?.querySelector('.needs');
  const why = form?.querySelector('.why');
  const how = form?.querySelector<HTMLAnchorElement>('.how');
  const id = form?.querySelector('.id');
  if (!form || !lock || !needs || !why || !how || !id) return;
  const services = [...form.querySelectorAll<HTMLInputElement>('input[name=service]')];
  const show = (service: HTMLInputElement): void => {
    const { pin = '', head = '', text = '', link = '', says = '' } = service.dataset;
    lock.style.setProperty('--x', `${pin}%`);
    needs.textContent = head;
    why.textContent = text;
    how.textContent = says;
    how.href = link;
    id.textContent = service.value;
  };
  for (const service of services) service.addEventListener('change', () => { show(service); });
  // The pins answer a click too. The list does the same job for a keyboard.
  lock.addEventListener('click', event => {
    const box = lock.getBoundingClientRect();
    const x = ((event.clientX - box.left) / box.width) * 100;
    const near = services.find(service => Math.abs(Number(service.dataset['pin']) - x) < 2.34);
    if (!near) return;
    near.checked = true;
    show(near);
  });
  const chosen = services.find(service => service.checked);
  if (chosen) show(chosen);
}
