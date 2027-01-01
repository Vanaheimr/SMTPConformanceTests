using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPInterop.LinuxTools.Tests
{

    /// <summary>
    /// GnuPG - an OpenPGP implementation that shares no code with Hermod or BouncyCastle - and Hermod's
    /// PGP/MIME (RFC 3156): what the one signs the other verifies, and what the one encrypts the other reads,
    /// with the keys GnuPG makes.
    /// </summary>
    /// <remarks>
    /// The key rings are in a directory of their own on the Linux side, never in that of the user, and go with it.
    /// </remarks>
    [TestFixture(KeyKind.RSA)]
    [TestFixture(KeyKind.Ed25519)]
    [TestFixture(KeyKind.NistP256)]
    [TestFixture(KeyKind.Brainpool)]
    [Category(TestCategories.Wsl)]
    [Parallelizable(ParallelScope.Self)]
    public sealed class GnuPGTests(GnuPGTests.KeyKind Kind)
    {

        public enum KeyKind { RSA, Ed25519, NistP256, Brainpool }

        private const String Passphrase  = "interop-passphrase";
        private const String Alice       = "alice@example.com";
        private const String Bob         = "bob@example.org";

        private String            shared  = "";        // files for both sides
        private String            home    = "";        // GNUPGHOME, on the Linux side
        private PgpSecretKeyRing  alice   = null!;
        private PgpPublicKeyRing  alicePub = null!;
        private PgpSecretKeyRing  bob     = null!;
        private PgpPublicKeyRing  bobPub  = null!;

        #region GnuPG

        private Wsl.Result Gpg(String Arguments)

            => Wsl.Run($"cd '{Wsl.ToWslPath(shared)}' && GNUPGHOME='{home}' gpg --batch --yes --no-tty --quiet --trust-model always " +
                       $"--pinentry-mode loopback --passphrase '{Passphrase}' {Arguments}",
                       TimeSpan.FromSeconds(90));

        private void MustGpg(String Arguments)
        {
            var result = Gpg(Arguments);
            Assert.That(result.Success, Is.True, $"gpg {Arguments}: {result}");
        }

        private String PathOf(String Name)
            => Path.Combine(shared, Name);


        [OneTimeSetUp]
        public void MakeKeys()
        {

            TestEnvironment.RequireWsl("gpg");

            shared = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"smtp-interop-gpg-{Guid.NewGuid():N}")).FullName;
            home   = Wsl.Run("mktemp -d /tmp/smtp-interop-gpg-XXXXXXXX", TimeSpan.FromSeconds(30)).StdOut.Trim();

            Assert.That(home, Does.StartWith("/tmp/smtp-interop-gpg-"));

            var (signing, encrypting) = Kind switch {
                                            KeyKind.RSA        => ("rsa3072",          "rsa3072"),
                                            KeyKind.Ed25519    => ("ed25519",          "cv25519"),
                                            KeyKind.NistP256   => ("nistp256",         "nistp256"),
                                            _                  => ("brainpoolP256r1",  "brainpoolP256r1")
                                        };

            // GnuPG 2.4.7 cannot always read back an Ed25519 key it has just made: once in a while its agent says
            // "Corrupted protection" when the key is exported. That is before any of it comes to Hermod, and
            // another key is made then - three times at most, and for nothing else.
            var script = $$"""
                         set -e
                         cd '{{Wsl.ToWslPath(shared)}}'
                         export GNUPGHOME='{{home}}'
                         G="gpg --batch --yes --no-tty --quiet --pinentry-mode loopback --passphrase {{Passphrase}}"
                         for who in '{{Alice}}' '{{Bob}}'; do
                             for attempt in 1 2 3; do
                                 $G --quick-gen-key "$who" {{signing}} sign never
                                 key=$($G --with-colons --list-keys "$who" | awk -F: '$1=="fpr"{print $10; exit}')
                                 $G --quick-add-key $key {{encrypting}} encr never
                                 if $G --armor --output "$who.sec" --export-secret-keys "$who" 2> "$who.err"; then break; fi
                                 cat "$who.err" >&2
                                 grep -q 'Corrupted protection' "$who.err"
                                 test $attempt -lt 3
                                 $G --delete-secret-and-public-key $key
                             done
                             $G --armor --output "$who.pub" --export "$who"
                         done
                         """;

            File.WriteAllText(PathOf("keys.sh"), script.Replace("\r\n", "\n"), new UTF8Encoding(false));

            var made = Wsl.Run($"bash '{Wsl.ToWslPath(PathOf("keys.sh"))}'", TimeSpan.FromSeconds(90));

            Assert.That(made.Success, Is.True, made.ToString());

            alice     = OpenPGP.ReadSecretKeyRing(File.ReadAllText(PathOf(Alice + ".sec")));
            alicePub  = OpenPGP.ReadPublicKeyRing(File.ReadAllText(PathOf(Alice + ".pub")));
            bob       = OpenPGP.ReadSecretKeyRing(File.ReadAllText(PathOf(Bob   + ".sec")));
            bobPub    = OpenPGP.ReadPublicKeyRing(File.ReadAllText(PathOf(Bob   + ".pub")));

        }

        [OneTimeTearDown]
        public void RemoveKeys()
        {

            if (home.StartsWith("/tmp/smtp-interop-gpg-", StringComparison.Ordinal))
                Wsl.Run($"GNUPGHOME='{home}' gpgconf --kill gpg-agent; rm -rf '{home}'", TimeSpan.FromSeconds(30));

            if (shared.Length > 0)
                Directory.Delete(shared, recursive: true);

        }

        #endregion

        #region Messages

        private const String Text = "Gr\u00FC\u00DFe, Bob!\nTrailing space   \nFrom here on\n.\n";

        // A part as RFC 3156 §3 wants it signed: 7bit, no white space at the end of a line.
        private const String Part = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=C3=BC=C3=9Fe, Bob!\r\nTrailing space  =20\r\n";

        private EMail Built(EMailSecurity Security)
        {

            var builder = new TextEMailBuilder {
                              From           = new EMailAddress("Alice", SimpleEMailAddress.Parse(Alice), alice, alicePub),
                              To             = new EMailAddress("Bob",   SimpleEMailAddress.Parse(Bob),   null,  bobPub),
                              Subject        = "interop",
                              Text           = Text,
                              SecurityLevel  = Security,
                              HashAlgorithm  = HashAlgorithmTag.Sha256,
                              Passphrase     = Passphrase
                          };

            return builder;

        }

        // The message as it goes out, cut at its boundary: no parser of Hermod's reads it.
        private static String[] PartsOf(EMail Mail)
        {

            var wire      = String.Join("\r\n", Mail.ToText(false)) + "\r\n";
            var boundary  = System.Text.RegularExpressions.Regex.Match(wire, "boundary=\"([^\"]+)\"").Groups[1].Value;

            return [ .. wire.Split("\r\n--" + boundary).Skip(1).SkipLast(1).Select(part => part[2..]) ];

        }

        private static String BodyOf(String Entity)
            => Entity[(Entity.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];

        private static EMail Multipart(String ContentType, params (String Type, String Body)[] Parts)

            => EMail.Parse((
                   $"From: {Alice}\r\nTo: {Bob}\r\nSubject: interop\r\nMIME-Version: 1.0\r\nContent-Type: {ContentType}; boundary=\"b-1\"\r\n\r\n" +
                   String.Concat(Parts.Select(part => "--b-1\r\n" + (part.Type.Length > 0 ? $"Content-Type: {part.Type}\r\n\r\n" : "") + part.Body + "\r\n")) +
                   "--b-1--").Split("\r\n"));

        #endregion


        [Test(Description = "RFC 3156 §5: GnuPG verifies the signature Hermod makes, over the octets of the first part as they are sent")]
        public void GnuPG_verifies_what_Hermod_signs()
        {

            var parts = PartsOf(Built(EMailSecurity.sign));

            Assert.That(parts, Has.Length.EqualTo(2));

            File.WriteAllBytes(PathOf("signed.part"), Encoding.UTF8.GetBytes(parts[0]));
            File.WriteAllText (PathOf("signed.asc"),  BodyOf(parts[1]));

            var result = Gpg("--status-fd 1 --verify signed.asc signed.part");

            Assert.That(result.StdOut, Does.Contain("[GNUPG:] GOODSIG").And.Contain(Alice), result.ToString());

        }


        [TestCase("--textmode", TestName = "Hermod verifies what GnuPG signs: a text")]
        [TestCase("",           TestName = "Hermod verifies what GnuPG signs: octets")]
        [Description("RFC 3156 §5, RFC 9580 §5.2.1: Hermod verifies the signature GnuPG makes, in either signature type")]
        public void Hermod_verifies_what_GnuPG_signs(String Mode)
        {

            var signedPart = Part[..^2];        // the CRLF before the delimiter is the delimiter's

            File.WriteAllBytes(PathOf("gpg.part"), Encoding.ASCII.GetBytes(signedPart));
            MustGpg($"{Mode} --local-user '{Alice}' --armor --output gpg.asc --detach-sign gpg.part");

            var armored = File.ReadAllText(PathOf("gpg.asc")).Replace("\r\n", "\n").TrimEnd('\n').Replace("\n", "\r\n");

            EMail Signed(String SignedPart)
                => Multipart("multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha512",
                             ("", SignedPart), ("application/pgp-signature", armored));

            Assert.Multiple(() => {
                Assert.That(Signed(signedPart).                       VerifyPgpSignature(alicePub).Status,  Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(Signed(signedPart.Replace("Bob", "Eve")). VerifyPgpSignature(alicePub).Status,  Is.EqualTo(PgpVerificationStatus.Invalid));
                Assert.That(Signed(signedPart).                       VerifyPgpSignature(bobPub).  Status,  Is.EqualTo(PgpVerificationStatus.NoMatchingKey));
            });

        }


        [Test(Description = "RFC 3156 §4, §6.2: GnuPG decrypts what Hermod encrypts, and finds its signature in it")]
        public void GnuPG_decrypts_what_Hermod_encrypts()
        {

            var parts = PartsOf(Built(EMailSecurity.encrypt));

            Assert.That(parts, Has.Length.EqualTo(2));

            File.WriteAllText(PathOf("hermod.asc"), BodyOf(parts[1]));

            var result = Gpg($"--status-fd 1 --local-user '{Bob}' --output hermod.txt --decrypt hermod.asc");

            Assert.That(result.StdOut, Does.Contain("[GNUPG:] DECRYPTION_OKAY").And.Contain("[GNUPG:] GOODSIG"), result.ToString());

            var entity = File.ReadAllText(PathOf("hermod.txt"));

            Assert.That(entity, Does.StartWith("Content-").And.Contain("text/plain"));

        }


        [TestCase("",                                                 TestName = "Hermod reads what GnuPG encrypts: by default")]
        [TestCase("--compress-algo zlib --cipher-algo AES256",        TestName = "Hermod reads what GnuPG encrypts: AES256, ZLIB")]
        [TestCase("--compress-algo none --hidden-recipient-default",  TestName = "Hermod reads what GnuPG encrypts: no recipient named, not compressed")]
        [Description("RFC 3156 §4, §6.2, RFC 9580 §5.13.1: Hermod decrypts what GnuPG encrypted and signed in one")]
        public void Hermod_reads_what_GnuPG_encrypts(String Options)
        {

            var recipient = Options.Contains("--hidden") ? "--hidden-recipient" : "--recipient";

            File.WriteAllBytes(PathOf("plain.part"), Encoding.ASCII.GetBytes(Part));
            MustGpg($"{Options.Replace("--hidden-recipient-default", "")} --local-user '{Alice}' {recipient} '{Bob}' --armor --output enc.asc --sign --encrypt plain.part");

            var mail = Multipart("multipart/encrypted; protocol=\"application/pgp-encrypted\"",
                                 ("application/pgp-encrypted", "Version: 1\r\n"),
                                 ("application/octet-stream",  File.ReadAllText(PathOf("enc.asc")).Replace("\r\n", "\n").Replace("\n", "\r\n")));

            var decrypted = mail.DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(decrypted.Signature.Status,                         Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", decrypted.Body.RawContent!),    Is.EqualTo(Part));
            });

        }

    }

}
