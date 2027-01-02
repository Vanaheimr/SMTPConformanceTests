using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Core.Fixtures
{

    public sealed class HermodSmtpServerFixtureOptions
    {

        /// <summary>
        /// The server's own name: the greeting, the EHLO reply and the <c>by</c> clause of <c>Received:</c>.
        /// </summary>
        public String                                     Hostname                 { get; init; } = "mx.hermod.test";

        /// <summary>
        /// Mail to these domains is delivered locally; anything else is a relay request.
        /// </summary>
        public IEnumerable<String>                        LocalDomains             { get; init; } = [ "hermod.test", "localhost" ];

        /// <summary>
        /// Configure a certificate: STARTTLS on the MTA and submission ports, and the implicit-TLS port.
        /// </summary>
        public Boolean                                    EnableTls                { get; init; } = false;

        public Boolean                                    RequireStartTls          { get; init; } = false;

        /// <summary>
        /// TLS with a PEM certificate file of the test's own (certbot's fullchain.pem: the
        /// certificate, then its intermediates) and its key file, read once at start - instead of
        /// the fixture's own certificate.
        /// </summary>
        public (String CertificatePath, String KeyPath)?  PemCertificate           { get; init; }

        /// <summary>
        /// TLS with a certificate the server asks for at every handshake - instead of the
        /// fixture's own certificate.
        /// </summary>
        public Func<String?, org.GraphDefined.Vanaheimr.Hermod.ServerCertificateChain?>?  CertificateSelector  { get; init; }

        /// <summary>
        /// Where the server listens, every port chosen by the system. Default: every IPv4 address -
        /// the interop tests reach the server from WSL, through the host's address, not loopback.
        /// </summary>
        public IReadOnlyList<System.Net.IPAddress>        ListenAddresses          { get; init; } = [ System.Net.IPAddress.Any ];

        public Int32                                      MaxMessageSize           { get; init; } = 1024 * 1024;

        public Int32                                      MaxRecipients            { get; init; } = 100;

        /// <summary>
        /// Hermod's own command line limit by default, not one of the suite's - what a test of
        /// the limit measures is the server's.
        /// </summary>
        public Int32                                      MaxCommandLineLength     { get; init; } = new SMTPServerConfig { Hostname = "mx.hermod.test" }.MaxCommandLineLength;

        public Int32                                      MaxTextLineLength        { get; init; } = 2048;

        public Boolean                                    RequireAuthForRelay      { get; init; } = true;

        public Boolean                                    RequireAuthOnSubmission  { get; init; } = true;

        public TimeSpan                                   SessionTimeout           { get; init; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// User name → clear-text password.
        /// </summary>
        public IEnumerable<KeyValuePair<String, String>>  Users                    { get; init; } = [ new("alice", "correct horse battery staple") ];

        /// <summary>
        /// The user store the server asks, instead of the one made of <see cref="Users"/> - one
        /// that fails, say.
        /// </summary>
        public IUserStore?                                UserStore                { get; init; }

        /// <summary>
        /// Rate limits. The default keeps the server's per-session limits but drops the
        /// three-second penalty after a failed AUTH, which would otherwise dominate the
        /// runtime of every negative authentication test.
        /// </summary>
        public RateLimitConfig                            RateLimits               { get; init; } = new() {
                                                                                                        AuthFailDelayMs              = 0,
                                                                                                        MaxAuthAttemptsPerIpPerHour  = 10000,
                                                                                                        MaxConnectionsPerIpPerMinute = 10000,
                                                                                                        MaxMessagesPerIpPerHour      = 10000
                                                                                                    };

        public StubDnsClient                              Dns                      { get; init; } = new();

        /// <summary>
        /// The DNS blocklists (RFC 5782) asked about clients; none by default.
        /// </summary>
        public DnsBlocklistConfig?                        DnsBlocklists            { get; init; }

        /// <summary>
        /// Whether a message that fails DMARC under p=reject is refused, though nothing else speaks
        /// against it (RFC 9989 §5.4 leaves that to the receiver). By default it is delivered as
        /// suspicious.
        /// </summary>
        public Boolean                                    RejectOnDmarcPolicy      { get; init; } = false;

        /// <summary>
        /// The operator's own decision about a message that fails DMARC under p=reject, instead of
        /// <see cref="RejectOnDmarcPolicy"/> - one that fails, say.
        /// </summary>
        public Func<DnsVerificationResult, System.Net.IPAddress, Boolean>?  DmarcDecision  { get; init; }

        /// <summary>
        /// Asked whether a domain is local, instead of <see cref="LocalDomains"/>.
        /// </summary>
        public Func<String, Boolean>?                     LocalDomainCheck         { get; init; }

        /// <summary>
        /// Listening sockets handed over for the MTA port, as systemd's socket activation does.
        /// </summary>
        public IReadOnlyList<System.Net.Sockets.Socket>   InheritedMtaSockets      { get; init; } = [];

        /// <summary>
        /// The SASL mechanisms offered and taken; null for the server's own choice.
        /// </summary>
        public IReadOnlyList<String>?                     AuthMechanisms           { get; init; }

        /// <summary>
        /// Whether AUTH is offered on the MTA port too, not on the submission ports only.
        /// </summary>
        public Boolean                                    AuthOnMtaPort            { get; init; } = true;

        /// <summary>
        /// Asked at RCPT whether a local recipient exists; none: every local address is taken.
        /// </summary>
        public IRecipientValidator?                       RecipientValidator       { get; init; }

        /// <summary>
        /// Takes the mail of a client that signed in (RFC 6409); none: the server stores or queues it.
        /// </summary>
        public IMailSubmission?                           MailSubmission           { get; init; }

        /// <summary>
        /// Whether the server has a queue for relayed mail at all.
        /// </summary>
        public Boolean                                    WithQueue                { get; init; } = true;

        /// <summary>
        /// Whether the server's queue is Hermod's own, files in the storage directory
        /// (<see cref="HermodSmtpServerFixture.FileQueue"/>), instead of the capturing one.
        /// </summary>
        public Boolean                                    WithFileQueue            { get; init; } = false;

        /// <summary>
        /// Whether a stored message that asks for a read receipt is answered with an MDN (RFC 8098),
        /// queued for relay.
        /// </summary>
        public Boolean                                    EnableAutoMdn            { get; init; } = false;

        /// <summary>
        /// Whether TLS reports (RFC 8460) delivered to a local mailbox are read and kept - under
        /// <c>tls-reports-received</c> in the storage directory.
        /// </summary>
        public Boolean                                    EnableTlsRptIngestion    { get; init; } = false;

        /// <summary>
        /// Whether the server sends DMARC reports (RFC 7489 §7) - the aggregate reports and the
        /// failure reports a policy asks for with ruf= -, queued for relay.
        /// </summary>
        public Boolean                                    EnableDmarcReporting     { get; init; } = false;

        /// <summary>
        /// Whether the server stores local mail in its own default store - files in the storage
        /// directory, <see cref="HermodSmtpServerFixture.StorageDirectory"/> - instead of the
        /// capturing one: what a server that is given no store does.
        /// </summary>
        public Boolean                                    DefaultFileStorage       { get; init; } = false;

    }


    /// <summary>
    /// Starts a real Hermod <see cref="SMTPServer"/> on three free ports — MTA,
    /// submission and implicit-TLS submission — with in-memory storage, queue and
    /// users, and a canned DNS.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>SMTPServer.Start()</c> does not return once it listens: it awaits the
    /// accept loops for the life of the server. The fixture therefore starts it
    /// without awaiting, and decides "up" by connecting.
    /// </para>
    /// <para>
    /// The server binds <c>IPAddress.Any</c> — it has no option for loopback — so
    /// the fixture's listeners are reachable from the LAN for the few seconds a
    /// test runs. Nothing about that is configurable here; it is noted in
    /// FINDINGS.md.
    /// </para>
    /// </remarks>
    public sealed class HermodSmtpServerFixture : IAsyncDisposable
    {

        public SMTPServer             Server            { get; }
        public SMTPServerConfig       Config            { get; }
        public CapturingMailStorage   Storage           { get; }
        public CapturingMailQueue     Queue             { get; }

        /// <summary>
        /// The queue of a server started with <see cref="HermodSmtpServerFixtureOptions.WithFileQueue"/>.
        /// </summary>
        public FileMailQueue?         FileQueue         { get; private init; }
        public InMemoryUserStore      Users             { get; }
        public CapturingLogger        Log               { get; }
        public StubDnsClient          Dns               { get; }
        public X509Certificate2?      Certificate       { get; }

        // The ports the system chose: the configuration asks for port 0, the server says where it landed.
        public UInt16                 MtaPort           => (UInt16) Server.MtaEndPoints[0].Port;
        public UInt16                 SubmissionPort    => (UInt16) Server.SubmissionEndPoints[0].Port;
        public UInt16                 ImplicitTlsPort   => (UInt16) Server.ImplicitTlsEndPoints[0].Port;

        public String                 Host              => "127.0.0.1";

        /// <summary>
        /// The server's storage directory: where its default store puts local mail.
        /// </summary>
        public String                 StorageDirectory  => directory;

        private readonly Task         runTask;
        private readonly String       directory;


        private HermodSmtpServerFixture(SMTPServer            Server,
                                        SMTPServerConfig      Config,
                                        CapturingMailStorage  Storage,
                                        CapturingMailQueue    Queue,
                                        InMemoryUserStore     Users,
                                        CapturingLogger       Log,
                                        StubDnsClient         Dns,
                                        X509Certificate2?     Certificate,
                                        Task                  RunTask,
                                        String                Directory)
        {
            this.Server       = Server;
            this.Config       = Config;
            this.Storage      = Storage;
            this.Queue        = Queue;
            this.Users        = Users;
            this.Log          = Log;
            this.Dns          = Dns;
            this.Certificate  = Certificate;
            this.runTask      = RunTask;
            this.directory    = Directory;
        }


        public static async Task<HermodSmtpServerFixture> StartAsync(HermodSmtpServerFixtureOptions? Options = null)
        {

            Options ??= new HermodSmtpServerFixtureOptions();

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-").FullName;

            String?            certificatePath  = null;
            X509Certificate2?  certificate      = null;

            var ownCertificate = Options.PemCertificate is not null || Options.CertificateSelector is not null;

            if (Options.EnableTls && !ownCertificate)
                (certificatePath, certificate) = TestCertificate.WritePfx(directory, Options.Hostname);

            // Port 0 everywhere: the system picks free ports while binding, so no other process can
            // take one between choosing and binding, and the server reports where it landed.
            var config  = new SMTPServerConfig {
                              Hostname                 = Options.Hostname,
                              ListenAddresses          = Options.ListenAddresses,
                              // default: port 0 - a number before Hermod 86b8b083, an IPPort since.
                              Port                     = default,
                              SubmissionPort           = default,
                              ImplicitTlsPort          = default,
                              EnableImplicitTls        = Options.EnableTls || ownCertificate,
                              MailStoragePath          = directory,
                              CertificatePath          = Options.PemCertificate?.CertificatePath ?? certificatePath,
                              CertificateKeyPath       = Options.PemCertificate?.KeyPath,
                              CertificatePassword      = certificatePath is not null ? TestCertificate.PfxPassword : null,
                              ServerCertificateSelector = Options.CertificateSelector,
                              SessionTimeout           = Options.SessionTimeout,
                              MaxMessageSize           = Options.MaxMessageSize,
                              MaxRecipients            = Options.MaxRecipients,
                              MaxCommandLineLength     = Options.MaxCommandLineLength,
                              MaxTextLineLength        = Options.MaxTextLineLength,
                              RequireStartTls          = Options.RequireStartTls,
                              LocalDomains             = [.. Options.LocalDomains],
                              RequireAuthForRelay      = Options.RequireAuthForRelay,
                              RequireAuthOnSubmission  = Options.RequireAuthOnSubmission,
                              RejectOnDmarcPolicy      = Options.DmarcDecision ?? (Options.RejectOnDmarcPolicy ? (_, _) => true : null),
                              LocalDomainCheck         = Options.LocalDomainCheck,
                              InheritedMtaSockets      = Options.InheritedMtaSockets,
                              DnsBlocklists            = Options.DnsBlocklists,
                              AuthMechanisms           = Options.AuthMechanisms,
                              AuthOnMtaPort            = Options.AuthOnMtaPort,
                              EnableAutoMdn            = Options.EnableAutoMdn,
                              EnableTlsRptIngestion    = Options.EnableTlsRptIngestion,
                              EnableDmarcReporting     = Options.EnableDmarcReporting,
                              EnableDmarcForensic      = Options.EnableDmarcReporting
                          };

            var storage = new CapturingMailStorage();
            var queue   = new CapturingMailQueue();
            var users   = new InMemoryUserStore(Options.Users);
            var log     = new CapturingLogger();
            var files   = Options.WithFileQueue ? new FileMailQueue(directory, log) : null;

            var server  = new SMTPServer(config,
                                         Options.Dns,
                                         log,
                                         Options.UserStore ?? users,
                                         Options.WithQueue ? (IMailQueue?) files ?? queue : null,
                                         Options.RateLimits,
                                         Options.DefaultFileStorage ? null : storage,
                                         Options.RecipientValidator,
                                         Options.MailSubmission);

            // Start() binds its listeners before its first await: a bind that failed shows up as an
            // already-faulted task, and the end points are known once it has returned.
            var runTask = server.Start();

            if (runTask.IsFaulted || server.MtaEndPoints.Count == 0)
            {
                try { await server.DisposeAsync(); } catch { }
                files?.Dispose();
                TryDelete(directory);
                throw new InvalidOperationException($"Hermod's SMTP server did not come up.\n{runTask.Exception?.ToString() ?? log.ToString()}");
            }

            return new HermodSmtpServerFixture(server, config, storage, queue, users, log, Options.Dns, certificate, runTask, directory) { FileQueue = files };

        }


        /// <summary>
        /// Connect to the MTA port (25 in production) and read the greeting.
        /// </summary>
        /// <param name="From">The local address to connect from; null: the platform's choice.</param>
        public Task<(RawSmtpClient Client, SmtpReply Greeting)> ConnectMtaAsync(System.Net.IPAddress? From = null)
            => RawSmtpClient.ConnectAndGreetAsync(Host, MtaPort, From: From);

        /// <summary>
        /// Connect to the submission port (587 in production) and read the greeting.
        /// </summary>
        public Task<(RawSmtpClient Client, SmtpReply Greeting)> ConnectSubmissionAsync()
            => RawSmtpClient.ConnectAndGreetAsync(Host, SubmissionPort);

        /// <summary>
        /// Connect to the implicit-TLS port (465 in production), handshake, and read the greeting.
        /// </summary>
        public Task<(RawSmtpClient Client, SmtpReply Greeting)> ConnectImplicitTlsAsync()
            => RawSmtpClient.ConnectAndGreetAsync(Host, ImplicitTlsPort, ImplicitTls: true);


        /// <summary>
        /// Connect to the MTA port, EHLO, and return the client ready for MAIL.
        /// </summary>
        /// <param name="From">The local address to connect from; null: the platform's choice.</param>
        public async Task<RawSmtpClient> ConnectAndEhloAsync(String Domain = "client.example", System.Net.IPAddress? From = null)
        {
            var (client, _) = await ConnectMtaAsync(From);
            await client.EhloAsync(Domain);
            return client;
        }


        /// <summary>
        /// Connect to the submission port (or the MTA port), EHLO, STARTTLS, EHLO, AUTH PLAIN -
        /// and return the client signed in, ready for MAIL. Needs <see cref="HermodSmtpServerFixtureOptions.EnableTls"/>.
        /// </summary>
        public async Task<RawSmtpClient> ConnectSignedInAsync(String   User      = "alice",
                                                              String   Password  = "correct horse battery staple",
                                                              Boolean  MtaPort   = false)
        {

            var (client, _) = MtaPort ? await ConnectMtaAsync() : await ConnectSubmissionAsync();
            await client.EhloAsync();
            await client.StartTlsAsync();
            await client.EhloAsync();

            var auth = await client.CommandAsync("AUTH PLAIN " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"\0{User}\0{Password}")));

            if (auth.Code != 235)
                throw new InvalidOperationException($"AUTH as {User} was answered {auth}.\n{client.Transcript}");

            return client;

        }


        private static void TryDelete(String directory)
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch
            {
                // a file still open; the temp directory will be cleaned eventually
            }
        }


        public async ValueTask DisposeAsync()
        {

            try
            {
                await Server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            }
            catch
            {
                // A session that hangs on shutdown is not what the test was about.
            }

            try
            {
                await runTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
                // Accept loops end in OperationCanceledException or ObjectDisposedException.
            }

            FileQueue?.Dispose();
            TryDelete(directory);

        }

    }

}
