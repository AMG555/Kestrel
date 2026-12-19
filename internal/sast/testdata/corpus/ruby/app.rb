def handler(params)
  path = params[:path]
  File.read(path)
  code = params[:code]
  eval(code)
end
