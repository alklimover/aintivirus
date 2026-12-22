class Aintivirus < Formula
  desc "Ultra-lightweight, internally hardened terminal antivirus for macOS"
  homepage "https://github.com/alklimover/aintivirus"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/alklimover/aintivirus/releases/download/v#{version}/aintivirus-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_ARM64_SHA256"
    else
      url "https://github.com/alklimover/aintivirus/releases/download/v#{version}/aintivirus-macos-x86_64.tar.gz"
      sha256 "REPLACE_WITH_X86_64_SHA256"
    end
  end

  def install
    bin.install "aintivirus"
    bin.install_symlink "aintivirus" => "av"
  end

  service do
    run [opt_bin/"aintivirus", "watch", "--threats-only", "--notify"]
    keep_alive true
    process_type :background
    log_path var/"log/aintivirus.log"
    error_log_path var/"log/aintivirus.log"
  end

  test do
    assert_match "aintivirus", shell_output("#{bin}/aintivirus --version")
    assert_match "Hardening", shell_output("#{bin}/aintivirus status")
  end
end
