using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SMTPConformance.Core.Scripted
{

    /// <summary>
    /// A name server on a loopback port of its own, for tests that ask through the DNS client the
    /// stack asks with - and not through a stub of it: what a record looks like on the wire, and
    /// what the client makes of it, is seen here only. It answers over UDP, with TXT and CNAME
    /// records (RFC 1035 §3.3.1, §3.3.14, §4.1), and shares no code with Hermod.
    /// </summary>
    public sealed class ScriptedDnsServer : IDisposable
    {

        private const Int32 TypeCNAME  = 5;
        private const Int32 TypeTXT    = 16;

        private readonly UdpClient                                      udp      = new (new IPEndPoint(IPAddress.Loopback, 0));
        private readonly Dictionary<String, (Int32 Type, String Data)>  records  = new (StringComparer.OrdinalIgnoreCase);
        private readonly List<String>                                   queries  = [];

        /// <summary>
        /// Whether the answer to an alias has the record it leads to in it, as the one of a resolver
        /// has (RFC 1034 §4.3.2, 3a) - or the CNAME alone, as a server answers that does not know
        /// the other zone.
        /// </summary>
        public Boolean  FollowsAliases    { get; init; } = true;

        public UInt16   Port
            => (UInt16) ((IPEndPoint) udp.Client.LocalEndPoint!).Port;

        /// <summary>
        /// The names asked for, in order.
        /// </summary>
        public String[] Queries
        {
            get { lock (queries) return [.. queries]; }
        }


        public ScriptedDnsServer()
        {
            _ = Task.Run(ServeAsync);
        }

        public void Text (String Name, String Text)    => records[Name] = (TypeTXT,   Text);
        public void Alias(String Name, String Target)  => records[Name] = (TypeCNAME, Target);


        private async Task ServeAsync()
        {
            try
            {
                while (true)
                {
                    var request = await udp.ReceiveAsync();
                    await udp.SendAsync(Answer(request.Buffer), request.RemoteEndPoint);
                }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException)         { }
        }

        private Byte[] Answer(Byte[] Query)
        {

            // §4.1.2: QNAME, labels with their length before them, then QTYPE and QCLASS.
            var labels  = new List<String>();
            var at      = 12;

            while (Query[at] != 0)
            {
                labels.Add(Encoding.ASCII.GetString(Query, at + 1, Query[at]));
                at += Query[at] + 1;
            }

            var name    = String.Join('.', labels);
            var type    = Query[at + 1] << 8 | Query[at + 2];
            var end     = at + 5;

            lock (queries)
                queries.Add(name);

            var answers = new List<Byte[]>();
            var known   = false;

            for (var hops = 0; hops < 8 && records.TryGetValue(name, out var record); hops++)
            {

                known = true;

                if (record.Type == TypeCNAME)
                    answers.Add(Record(name, TypeCNAME, Name(record.Data)));

                else if (type == TypeTXT)
                    answers.Add(Record(name, TypeTXT, CharacterStrings(record.Data)));

                if (record.Type != TypeCNAME || !FollowsAliases)
                    break;

                name = record.Data;

            }

            // §4.1.1: the ID of the query; QR, and RD as it came; RA, and NXDOMAIN for a name not
            // known; one question, the answers.
            return [ Query[0], Query[1], (Byte) (0x80 | Query[2] & 0x01), (Byte) (0x80 | (known ? 0 : 3)),
                     0, 1, 0, (Byte) answers.Count, 0, 0, 0, 0,
                     .. Query[12..end],
                     .. answers.SelectMany(answer => answer) ];

        }

        private static Byte[] Record(String Owner, Int32 Type, Byte[] Data)
            => [ .. Name(Owner), 0, (Byte) Type, 0, 1, 0, 0, 1, 44, (Byte) (Data.Length >> 8), (Byte) Data.Length, .. Data ];

        private static Byte[] Name(String Name)
            => [ .. Name.Split('.').SelectMany(label => (Byte[]) [ (Byte) label.Length, .. Encoding.ASCII.GetBytes(label) ]), 0 ];

        private static Byte[] CharacterStrings(String Text)
            => [ .. Encoding.ASCII.GetBytes(Text).Chunk(255).SelectMany(part => (Byte[]) [ (Byte) part.Length, .. part ]) ];

        public void Dispose()
            => udp.Dispose();

    }

}
