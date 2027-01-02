using System.Diagnostics;
using System.Reflection;
using System.Text.RegularExpressions;

namespace SMTPConformance.Core
{

    /// <summary>
    /// Runs tests of a test assembly once more, in a process of its own that has no ICU and no
    /// cultures: the "globalization-invariant mode" of .NET, which a program without the ICU
    /// libraries - one in a small container image - is run in. The mode is set before a process
    /// starts and cannot be changed in it, hence the second process.
    /// </summary>
    public static class GlobalizationMode
    {

        /// <summary>
        /// What came of the tests: how many passed and how many failed, and what the run printed.
        /// </summary>
        public sealed record Result(Int32 Passed, Int32 Failed, String Output);


        /// <summary>
        /// Run the tests of an assembly that a filter names.
        /// </summary>
        /// <param name="Assembly">The test assembly.</param>
        /// <param name="Filter">The filter, as "dotnet test --filter" has it.</param>
        /// <param name="Invariant">Whether the process is in the globalization-invariant mode.</param>
        public static async Task<Result> RunTests(Assembly Assembly, String Filter, Boolean Invariant)
        {

            var start = new ProcessStartInfo("dotnet") {
                            RedirectStandardOutput  = true,
                            RedirectStandardError   = true,
                            UseShellExecute         = false,
                            CreateNoWindow          = true
                        };

            start.ArgumentList.Add("test");
            start.ArgumentList.Add(Assembly.Location);
            start.ArgumentList.Add("--filter");
            start.ArgumentList.Add(Filter);

            start.Environment["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"]  = Invariant ? "1" : "0";
            start.Environment["DOTNET_CLI_UI_LANGUAGE"]                 = "en";

            using var process  = Process.Start(start) ?? throw new InvalidOperationException("dotnet did not start");
            using var timeout  = new CancellationTokenSource(TimeSpan.FromMinutes(2));

            var output  = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error   = process.StandardError. ReadToEndAsync(timeout.Token);

            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException($"The tests \"{Filter}\" of {Assembly.GetName().Name} did not end within two minutes");
            }

            var text     = await output + await error;
            var summary  = Regex.Match(text, @"Failed:\s*(\d+), Passed:\s*(\d+)");

            return summary.Success
                       ? new Result(Int32.Parse(summary.Groups[2].Value), Int32.Parse(summary.Groups[1].Value), text)
                       : throw new InvalidOperationException($"The tests \"{Filter}\" of {Assembly.GetName().Name} gave no result:\n{text}");

        }

    }

}
