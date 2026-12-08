using DotnetWhoisCLI.Cli;

namespace DotnetWhoisCLI;

public static class Program
{
    public static Task<int> Main(string[] args)
    {
        CommandLineApp.ConfigureConsoleEncoding();
        return CommandLineApp.InvokeAsync(args);
    }
}
