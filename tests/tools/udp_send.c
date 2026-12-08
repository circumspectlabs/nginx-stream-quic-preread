/*
 * A UDP datagram sender for the e2e forwarding test: sends every
 * given file as one datagram, in order, from one single socket —
 * one source port, so all the datagrams belong to one stream
 * session, exactly like a client sending a multi-datagram flight.
 *
 *     cc -O2 -o udp_send tests/tools/udp_send.c
 *     ./udp_send <ip> <port> <file1> <file2> ...
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int
main (int argc, char **argv) {
	struct sockaddr_in sa;
	unsigned char buf[65535];
	FILE *f;
	size_t n;
	int fd, i;

	if (argc < 4) {
		fprintf (stderr, "usage: %s <ip> <port> <file>...\n", argv[0]);
		return 2;
	}

	memset (&sa, 0, sizeof (sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = inet_addr (argv[1]);
	sa.sin_port = htons (atoi (argv[2]));

	fd = socket (AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror ("socket");
		return 1;
	}

	for (i = 3; i < argc; i++) {
		f = fopen (argv[i], "rb");
		if (f == NULL) {
			perror (argv[i]);
			return 1;
		}

		n = fread (buf, 1, sizeof (buf), f);
		fclose (f);

		if (n == 0) {
			fprintf (stderr, "%s is empty\n", argv[i]);
			return 1;
		}

		if (sendto (fd, buf, n, 0, (struct sockaddr *)&sa, sizeof (sa)) < 0) {
			perror ("sendto");
			return 1;
		}
	}

	close (fd);

	return 0;
}
