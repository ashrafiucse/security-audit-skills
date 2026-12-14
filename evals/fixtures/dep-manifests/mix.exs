defmodule DepManifests.MixProject do
  use Mix.Project

  def project do
    [
      app: :dep_manifests,
      version: "0.1.0",
      elixir: "~> 1.14",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [extra_applications: [:logger]]
  end

  defp deps do
    [
      {:phoenix, "~> 1.6"},
      {:plug_crypto, "~> 1.2"},
      {:jason, "~> 1.3"},
      {:local_util, path: "deps/local_util"}
    ]
  end
end
