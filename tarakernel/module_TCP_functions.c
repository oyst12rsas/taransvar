//module_TCP_functions.c
//#include <ctype.h>

int isprintable(char ch)
{
  //Note! There's isprint() funciton but it doesn't work on Ubuntu22 server.. So implemented this instead...
  if (ch >= 'a' && ch <= 'z') return 1;
  if (ch >= 'A' && ch <= 'Z') return 1;
  if (ch >= '0' && ch <= '9') return 1;
  if (strchr("!@#$%^&*()_+=-[]{}\\| ", ch) != 0) return 1;
  return 0;
}

__be32 hexstr_to_ip(const char *str)
{
    unsigned int val;

    if (kstrtouint(str, 16, &val) < 0)
        return 0;

    return htonl(val);
}

/* getTcpPayload() removed: it was unused, copied TCP payload bytes (which
 * TaraSec must not inspect) and read past the skb without bounds checks. */
