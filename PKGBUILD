pkgname=gxfp5120-linux-git
pkgver=r1.7629582
pkgrel=1
pkgdesc='Unofficial libfprint driver for the Goodix GXFP5120 fingerprint sensor (ITE EC)'
arch=('x86_64')
url='https://github.com/semiflux/gxfp5120-linux'
license=('LGPL-2.1-or-later')
depends=('fprintd' 'glib2' 'glibc' 'libgcc' 'libgudev' 'libgusb' 'openssl' 'pixman')
makedepends=('git' 'gcc' 'meson' 'ninja' 'pkgconf' 'python')
provides=('libfprint' 'libfprint-2.so=2-64')
conflicts=('libfprint')
install=gxfp5120-linux-git.install
source=("gxfp5120-linux::git+https://github.com/semiflux/gxfp5120-linux.git"
        "libfprint-v1.94.100.tar.gz::https://gitlab.freedesktop.org/libfprint/libfprint/-/archive/v1.94.100/libfprint-v1.94.100.tar.gz")
sha256sums=('SKIP'
            'edc90e02f330a7595ceaf37f2c6ec32ed43541347fe936d3273b0bb2524fd19c')

pkgver() {
  cd "$srcdir/gxfp5120-linux"
  printf 'r%s.%s' "$(git rev-list --count HEAD)" "$(git rev-parse --short HEAD)"
}

build() {
  cd "$srcdir/gxfp5120-linux"
  driver/apply.sh "$srcdir/libfprint-v1.94.100"
  cd "$srcdir/libfprint-v1.94.100"
  meson setup _b \
    -Ddrivers=gxfp5120 \
    -Dintrospection=false \
    -Ddoc=false \
    -Dgtk-examples=false \
    -Dinstalled-tests=false \
    -Dudev_hwdb=disabled \
    --prefix=/usr \
    --libdir=lib
  ninja -C _b
}

package() {
  cd "$srcdir/libfprint-v1.94.100"
  DESTDIR="$pkgdir" meson install -C _b --no-rebuild
  install -Dm0644 "$srcdir/gxfp5120-linux/driver/gxfp5120/cc90.hex" "$pkgdir/etc/gxfp5120/cc90.hex"
  install -Dm0755 "$srcdir/gxfp5120-linux/driver/boot-bind/gxfp5120-spidev-bind.sh" "$pkgdir/usr/bin/gxfp5120-spidev-bind"
  install -d -m0755 "$pkgdir/etc/udev/rules.d"
  sed 's|/usr/local/sbin/gxfp5120-spidev-bind|/usr/bin/gxfp5120-spidev-bind|' "$srcdir/gxfp5120-linux/driver/boot-bind/70-gxfp5120-spidev.rules" > "$pkgdir/etc/udev/rules.d/70-gxfp5120-spidev.rules"
  chmod 0644 "$pkgdir/etc/udev/rules.d/70-gxfp5120-spidev.rules"
  install -Dm0644 "$srcdir/gxfp5120-linux/driver/boot-bind/fprintd-gxfp5120.conf" "$pkgdir/etc/systemd/system/fprintd.service.d/gxfp5120.conf"
  install -d -m0755 "$pkgdir/var/lib/gxfp5120"
}
