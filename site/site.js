const button = document.querySelector('#copy-install')
const status = document.querySelector('#copy-status')
button.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(document.querySelector('#install-command').textContent.trim())
    status.textContent = 'Команда скопирована.'
  } catch {
    status.textContent = 'Выделите команду и скопируйте её вручную.'
  }
})
