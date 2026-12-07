-- Pandoc Lua filter for the SDSSA report (LaTeX output only).
-- * inline code: breakable at . / _ $ ( and styled with \code{}
-- * <div class="hashes">: rendered in a shaded box
-- * paragraphs between the "References" heading and the first "Appendix" heading: hanging-indent list
-- * "Appendix A" starts on a new page

if not FORMAT:match('latex') then
  return {}
end

local ESC = {
  ['\\'] = '\\textbackslash{}', ['{'] = '\\{', ['}'] = '\\}', ['$'] = '\\$',
  ['&'] = '\\&', ['#'] = '\\#', ['%'] = '\\%', ['_'] = '\\_',
  ['^'] = '\\^{}', ['~'] = '\\~{}',
}
local function tex_escape(s)
  return (s:gsub('[\\{}$&#%%_%^~]', ESC))
end

function Code(el)
  local t = tex_escape(el.text)
  -- allow line breaks after separators that appear in Java / Smali / paths
  t = t:gsub('([%./%(])', '%1\\allowbreak{}')
  t = t:gsub('(\\_)', '%1\\allowbreak{}')
  t = t:gsub('(\\%$)', '%1\\allowbreak{}')
  return pandoc.RawInline('latex', '\\code{' .. t .. '}')
end

function Div(el)
  if el.classes:includes('hashes') then
    local out = { pandoc.RawBlock('latex', '\\begin{hashbox}') }
    for _, b in ipairs(el.content) do table.insert(out, b) end
    table.insert(out, pandoc.RawBlock('latex', '\\end{hashbox}'))
    return out
  end
end

function Pandoc(doc)
  local blocks = {}
  local in_refs = false
  for _, b in ipairs(doc.blocks) do
    if b.t == 'Header' and b.level == 1 and pandoc.utils.stringify(b):match('^Appendix') then
      if in_refs then
        table.insert(blocks, pandoc.RawBlock('latex', '\\end{references}'))
        in_refs = false
      end
      if pandoc.utils.stringify(b):match('^Appendix A') then
        table.insert(blocks, pandoc.RawBlock('latex', '\\clearpage'))
      end
    end
    if in_refs and b.t == 'Para' then
      table.insert(b.content, 1, pandoc.RawInline('latex', '\\item[]'))
    end
    table.insert(blocks, b)
    if b.t == 'Header' and pandoc.utils.stringify(b) == 'References' then
      in_refs = true
      table.insert(blocks, pandoc.RawBlock('latex', '\\begin{references}'))
    end
  end
  if in_refs then
    table.insert(blocks, pandoc.RawBlock('latex', '\\end{references}'))
  end
  doc.blocks = blocks
  return doc
end
