// gpio-scan.c — identify the GPIO line that carries the ITE EC bridge's
// per-parcel data-ready pulse.
//
// Why: the GXFP5120 ACPI _CRS patches both pins at runtime from GNVS
// (GpioInt pin = GNUM(GFPS), GpioIo pin = GNUM(GFPI)), so the "gpio 17" in
// the port notes is only valid for the machine they were taken on. If the
// pulses land on some other line here, every IRQ-paced read times out with
// "0 parcels" while plain mailbox reads keep working — exactly the failure
// seen after the handshake completed.
//
// Method: hold every claimable line of one gpiochip as an input with both-edge
// events at the SAME time, write a frame sequence over SPI, then report which
// lines saw edges. Input-only requests, released at once at exit.
//
// usage: gpio-scan <spidev> <gpiochipN> <mode> <hz> <hex[,hex...]|-> <gap-ms> <listen-ms>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/ioctl.h>
#include <linux/spi/spidev.h>
#include <linux/gpio.h>

#define MAX_CHUNKS 8
#define CHUNK_LINES 64

static int spifd;
static uint32_t HZ;

static size_t
hex2bin (const char *h, uint8_t *out, size_t max)
{
  size_t n = 0;

  for (const char *p = h; p[0] && p[1]; p += 2)
    {
      unsigned v;

      if (n >= max || sscanf (p, "%2x", &v) != 1)
        break;
      out[n++] = (uint8_t) v;
    }
  return n;
}

static void
sleep_ms (long ms)
{
  struct timespec ts;

  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (ms % 1000) * 1000000L;
  nanosleep (&ts, NULL);
}

static long long
now_ms (void)
{
  struct timespec ts;

  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* same framing as the driver: cc f2 <ctr> + payload, zero padded to 4 B */
static int
write_milan (const uint8_t *frame, size_t flen)
{
  uint8_t tx[1024], rx[1024];
  size_t pad;
  struct spi_ioc_transfer tr;

  if (flen > sizeof (tx) - 4)
    return -1;
  tx[0] = 0xcc;
  tx[1] = 0xf2;
  tx[2] = 0x00;
  tx[3] = 0x01;
  memcpy (tx + 4, frame, flen);
  pad = (4 - (flen & 3)) & 3;
  memset (tx + 4 + flen, 0, pad);

  memset (&tr, 0, sizeof (tr));
  tr.tx_buf = (unsigned long) tx;
  tr.rx_buf = (unsigned long) rx;
  tr.len = (uint32_t) (4 + flen + pad);
  tr.speed_hz = HZ;
  tr.bits_per_word = 8;
  return ioctl (spifd, SPI_IOC_MESSAGE (1), &tr) == (int) tr.len ? 0 : -1;
}

int
main (int argc, char **argv)
{
  uint8_t mode;
  struct gpiochip_info ci;
  int chip;
  unsigned nlines, ncand = 0, nchunks = 0, nwatched = 0;
  char (*names)[32];
  unsigned *cand, *rising, *falling;
  int fds[MAX_CHUNKS];
  const char *write_seq;
  long gap_ms, listen_ms;
  long long deadline;

  if (argc < 8)
    {
      fprintf (stderr, "usage: %s spidev gpiochipN mode hz hex[,hex...]|- gap_ms listen_ms\n",
               argv[0]);
      return 2;
    }

  mode = (uint8_t) strtoul (argv[3], NULL, 0);
  HZ = (uint32_t) strtoul (argv[4], NULL, 0);
  write_seq = argv[5];
  gap_ms = strtol (argv[6], NULL, 0);
  listen_ms = strtol (argv[7], NULL, 0);

  spifd = open (argv[1], O_RDWR);
  if (spifd < 0)
    {
      fprintf (stderr, "open %s: %s\n", argv[1], strerror (errno));
      return 1;
    }
  {
    uint8_t bits = 8;

    if (ioctl (spifd, SPI_IOC_WR_MODE, &mode) < 0 ||
        ioctl (spifd, SPI_IOC_WR_BITS_PER_WORD, &bits) < 0 ||
        ioctl (spifd, SPI_IOC_WR_MAX_SPEED_HZ, &HZ) < 0)
      {
        fprintf (stderr, "spidev config: %s\n", strerror (errno));
        return 1;
      }
  }

  chip = open (argv[2], O_RDWR);
  if (chip < 0)
    {
      fprintf (stderr, "open %s: %s\n", argv[2], strerror (errno));
      return 1;
    }
  memset (&ci, 0, sizeof (ci));
  if (ioctl (chip, GPIO_GET_CHIPINFO_IOCTL, &ci) < 0)
    {
      fprintf (stderr, "GPIO_GET_CHIPINFO: %s\n", strerror (errno));
      return 1;
    }
  printf ("chip %s (%s): %u lines\n", ci.name, ci.label, ci.lines);

  nlines = ci.lines;
  names = calloc (nlines, sizeof (*names));
  cand = calloc (nlines, sizeof (*cand));
  rising = calloc (nlines, sizeof (*rising));
  falling = calloc (nlines, sizeof (*falling));

  /* claim-test every line on its own; keep the ones that accept input+edges */
  for (unsigned l = 0; l < nlines; l++)
    {
      struct gpio_v2_line_info info;
      struct gpio_v2_line_request req;

      memset (&info, 0, sizeof (info));
      info.offset = l;
      if (ioctl (chip, GPIO_V2_GET_LINEINFO_IOCTL, &info) == 0)
        snprintf (names[l], 32, "%.31s", info.name);

      memset (&req, 0, sizeof (req));
      req.offsets[0] = l;
      req.num_lines = 1;
      req.config.flags = GPIO_V2_LINE_FLAG_INPUT |
                         GPIO_V2_LINE_FLAG_EDGE_RISING |
                         GPIO_V2_LINE_FLAG_EDGE_FALLING;
      snprintf (req.consumer, sizeof (req.consumer), "gxfp-scan");
      if (ioctl (chip, GPIO_V2_GET_LINE_IOCTL, &req) == 0)
        {
          close (req.fd);
          cand[ncand++] = l;
        }
    }
  printf ("claimable: %u of %u\n\n", ncand, nlines);

  /* hold them all at once (chunks of 64, fds kept open) */
  for (unsigned i = 0; i < ncand && nchunks < MAX_CHUNKS; i += CHUNK_LINES)
    {
      struct gpio_v2_line_request req;
      unsigned n = ncand - i < CHUNK_LINES ? ncand - i : CHUNK_LINES;

      memset (&req, 0, sizeof (req));
      req.num_lines = n;
      for (unsigned k = 0; k < n; k++)
        req.offsets[k] = cand[i + k];
      req.config.flags = GPIO_V2_LINE_FLAG_INPUT |
                         GPIO_V2_LINE_FLAG_EDGE_RISING |
                         GPIO_V2_LINE_FLAG_EDGE_FALLING;
      snprintf (req.consumer, sizeof (req.consumer), "gxfp-scan");
      if (ioctl (chip, GPIO_V2_GET_LINE_IOCTL, &req) < 0)
        {
          fprintf (stderr, "chunk @%u: %s\n", i, strerror (errno));
          continue;
        }
      fds[nchunks] = req.fd;
      nwatched += n;
      nchunks++;
    }

  /* drop anything already queued so a stale event is not counted */
  for (unsigned c = 0; c < nchunks; c++)
    {
      struct gpio_v2_line_event ev;

      fcntl (fds[c], F_SETFL, O_NONBLOCK);
      while (read (fds[c], &ev, sizeof (ev)) == sizeof (ev))
        ;
    }

  /* fire the frames */
  if (strcmp (write_seq, "-") != 0)
    {
      char *copy = strdup (write_seq);
      char *save = NULL;

      for (char *tok = strtok_r (copy, ",", &save); tok;
           tok = strtok_r (NULL, ",", &save))
        {
          uint8_t f[256];
          size_t fl = hex2bin (tok, f, sizeof (f));

          if (fl >= 6 && write_milan (f, fl) < 0)
            fprintf (stderr, "spi write %s: %s\n", tok, strerror (errno));
          if (gap_ms > 0)
            sleep_ms (gap_ms);
        }
      free (copy);
    }

  /* count edges */
  deadline = now_ms () + listen_ms;
  while (now_ms () < deadline && nchunks > 0)
    {
      struct pollfd pfd[MAX_CHUNKS];
      int pr, remain = (int) (deadline - now_ms ());

      if (remain <= 0)
        break;
      for (unsigned c = 0; c < nchunks; c++)
        {
          pfd[c].fd = fds[c];
          pfd[c].events = POLLIN;
          pfd[c].revents = 0;
        }
      pr = poll (pfd, nchunks, remain);
      if (pr <= 0)
        continue;
      for (unsigned c = 0; c < nchunks; c++)
        {
          struct gpio_v2_line_event ev;

          if (!(pfd[c].revents & POLLIN))
            continue;
          while (read (fds[c], &ev, sizeof (ev)) == sizeof (ev))
            {
              if (ev.offset >= nlines)
                continue;
              if (ev.id == GPIO_V2_LINE_EVENT_FALLING_EDGE)
                falling[ev.offset]++;
              else
                rising[ev.offset]++;
            }
        }
    }

  printf ("line  name                              rise fall\n");
  for (unsigned l = 0; l < nlines; l++)
    if (rising[l] || falling[l])
      printf ("%4u  %-32s %4u %4u\n", l, names[l], rising[l], falling[l]);
  printf ("\n(nonzero lines only; %u claimable, %u watched)\n",
          ncand, nwatched);

  for (unsigned c = 0; c < nchunks; c++)
    close (fds[c]);
  close (chip);
  close (spifd);
  return 0;
}
