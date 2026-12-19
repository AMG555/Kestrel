export function categoryLabel(cat) {
  return cat ? String(cat).replace(/_/g, ' ') : 'general'
}

export function toolCommandLine(tool) {
  if (!tool) return ''
  const args = Array.isArray(tool.args) ? tool.args.join(' ') : ''
  return `${tool.command || ''} ${args}`.trim()
}

export function filterTools(tools, search) {
  const list = Array.isArray(tools) ? tools : []
  const needle = String(search || '').trim().toLowerCase()
  if (!needle) return list
  return list.filter(tool => {
    const fields = [
      tool?.name,
      tool?.command,
      tool?.short_description,
      tool?.description,
    ]
    return fields.some(value => String(value || '').toLowerCase().includes(needle))
  })
}
