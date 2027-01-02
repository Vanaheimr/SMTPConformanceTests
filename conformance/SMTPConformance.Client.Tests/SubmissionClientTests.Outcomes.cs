using System.Collections.Concurrent;
using System.Text;

using Microsoft.Extensions.Logging;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What the submission client tells the program that uses it: in its log, and as the outcome of a
    /// message that was not sent.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        #region C-51: the password, and the log

        /// <summary>
        /// A logger that keeps every line of every level.
        /// </summary>
        private sealed class KeepingLoggers : ILoggerFactory, Microsoft.Extensions.Logging.ILogger
        {

            public ConcurrentQueue<String> Lines { get; } = new();

            public void         AddProvider(ILoggerProvider Provider)                          { }
            public Microsoft.Extensions.Logging.ILogger  CreateLogger(String CategoryName)     => this;
            public void         Dispose()                                                      { }
            public IDisposable? BeginScope<TState>(TState State) where TState : notnull        => null;
            public Boolean      IsEnabled(Microsoft.Extensions.Logging.LogLevel LogLevel)      => true;

            public void Log<TState>(Microsoft.Extensions.Logging.LogLevel LogLevel, EventId EventId, TState State, Exception? Exception, Func<TState, Exception?, String> Formatter)
                => Lines.Enqueue(Formatter(State, Exception));

        }


        [TestCase("PLAIN", Category = TestCategories.KnownIssue)]
        [TestCase("LOGIN", Category = TestCategories.KnownIssue)]
        [TestCase("SCRAM-SHA-256")]
        [Property("Finding", "C-51")]
        [Description("RFC 4616 §5: PLAIN \"relies on a lower-level security layer to protect the user's password\" - it says nothing of a log file. But a program that turns the client's trace on, to see why a mail is not sent, does not expect the password of the account in its log")]
        public async Task The_password_is_not_in_the_log(String Mechanism)
        {

            const String Login     = "alice";
            const String Password  = "correct horse battery staple";

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ Mechanism ], ScramPassword = Password };
            await using var server = ScriptedSmtpServer.Start(script);

            var loggers       = new KeepingLoggers();
            using var client  = new SMTPSubmissionClient(
                                    DomainName.Parse("127.0.0.1"),
                                    IPPort.Parse(server.Port),
                                    Login:                       Login,
                                    Password:                    Password,
                                    LocalDomain:                 "client.example",
                                    UseTLS:                      TLSUsage.STARTTLS,
                                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                    ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                    CommandTimeout:              TimeSpan.FromSeconds(10),
                                    LoggerFactory:               loggers
                                );

            await client.SendWithResult(Message("hello"), NumberOfRetries: 0);

            Assert.That(AuthCommands(script).Count, Is.GreaterThan(0), "the client signs in" + Explain(server));

            // In the clear, and as the mechanisms write it.
            String[] forms = [ Password,
                               Convert.ToBase64String(Encoding.UTF8.GetBytes(Password)),
                               Convert.ToBase64String(Encoding.UTF8.GetBytes($"\0{Login}\0{Password}")) ];

            Assert.Multiple(() => {
                Assert.That(loggers.Lines.Where(line => line.Contains("EHLO")),                                                       Is.Not.Empty,  "the commands are in the log");
                Assert.That(loggers.Lines.Where(line => forms.Any(form => line.Contains(form, StringComparison.Ordinal))),            Is.Empty,      "the password is not");
            });

        }

        private static IReadOnlyList<String> AuthCommands(SmtpServerScript Script)
        {
            lock (Script.Commands)
                return [ .. Script.Commands.Select(command => command.Line).Where(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase)) ];
        }

        #endregion

        #region C-52: a server that greets with a refusal

        [TestCase("421 4.3.2 Service not available",  421,  Category = TestCategories.KnownIssue)]
        [TestCase("554 5.7.1 No SMTP service here",   554,  Category = TestCategories.KnownIssue)]
        [Property("Finding", "C-52")]
        [Description("RFC 5321 §3.1: \"a server may ... formally reject a mail session while still allowing the initial connection as follows: a 554 response MAY be given in the initial connection opening message instead of the 220\", and §4.2.3, \"421 <domain> Service not available, closing transmission channel\" - the client has shown no login by then, and does not say that it was wrong: a program that believes it asks its user for another password")]
        public async Task A_server_that_greets_with_a_refusal_says_nothing_of_the_login(String Greeting, Int32 Code)
        {

            var script = new SmtpServerScript { Greeting = Greeting };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, Login: "alice", Password: "correct horse battery staple");

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result.Status,                    Is.Not.EqualTo(MailSentStatus.ok),            result.ToString());
                Assert.That(result.Status,                    Is.Not.EqualTo(MailSentStatus.InvalidLogin),  result.ToString());
                Assert.That((Int32?) result.StatusCode,       Is.EqualTo(Code),                             "the reply is there" + Explain(server));
            });

        }


        [Test(Description = "RFC 4954 §6: 535 5.7.8 \"Authentication credentials invalid\" is what says that the login was wrong - the guard for C-52")]
        [Property("Finding", "C-52")]
        public async Task A_login_the_server_refuses_is_an_invalid_login()
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ "PLAIN" ], AuthReply = "535 5.7.8 Authentication credentials invalid" };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, "alice", "wrong");

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);

            Assert.That(result.Status, Is.EqualTo(MailSentStatus.InvalidLogin), result + Explain(server));

        }

        #endregion

        #region C-53: a second message, while the first is being sent

        [TestCase(1, Category = TestCategories.KnownIssue)]
        [TestCase(20)]
        [Property("Finding", "C-53")]
        [Description("RFC 5321 §4.5.3.2.6 gives the end of data ten minutes. A client sends one message after another, and the second waits for the first: when its own RequestTimeout is over by then, that is a timeout, and is said to be one")]
        public async Task A_message_that_waited_for_another_one_too_long_has_timed_out(Int32 Seconds)
        {

            var script = new SmtpServerScript { EndOfDataDelay = TimeSpan.FromSeconds(4) };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            var first = client.SendWithResult(Message("first"), NumberOfRetries: 0);

            for (var i = 0; i < 200 && !CommandLinesOf(script).Contains("DATA"); i++)
                await Task.Delay(20);

            var second = await client.SendWithResult(Message("second"), NumberOfRetries: 0, RequestTimeout: TimeSpan.FromSeconds(Seconds));

            Assert.Multiple(async () => {
                Assert.That((await first).Status,  Is.EqualTo(MailSentStatus.ok),                                             "the first" + Explain(server));
                Assert.That(second.Status,         Is.EqualTo(Seconds < 4 ? MailSentStatus.Timeout : MailSentStatus.ok),      "the second" + Explain(server));
            });

        }

        private static IReadOnlyList<String> CommandLinesOf(SmtpServerScript Script)
        {
            lock (Script.Commands)
                return [ .. Script.Commands.Select(command => command.Line) ];
        }

        #endregion

    }

}
