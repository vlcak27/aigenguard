# Homebrew formula for AigenGuard.
#
# This belongs in a tap repository named `vlcak27/homebrew-aigenguard`
# (file: Formula/aigenguard.rb). Users then run:
#
#   brew install vlcak27/aigenguard/aigenguard
#
# AigenGuard has zero runtime dependencies, so no `resource` stanzas are needed.
# Fill in `url`/`sha256` from the published PyPI sdist (see docs/homebrew.md).
class Aigenguard < Formula
  include Language::Python::Virtualenv

  desc "Local-first, zero-dependency pre-commit guard for AI-agent repositories"
  homepage "https://github.com/vlcak27/aigenguard"
  url "https://files.pythonhosted.org/packages/source/a/aigenguard/aigenguard-1.0.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO: sdist sha256
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "aigenguard 1.0.0", shell_output("#{bin}/aigenguard --version")
    # agentbom backward-compat alias.
    assert_match "aigenguard", shell_output("#{bin}/agentbom --version")
    # A scan of an empty dir exits cleanly (no findings).
    (testpath/"agent").mkpath
    system bin/"aigenguard", "scan", testpath/"agent"
  end
end
