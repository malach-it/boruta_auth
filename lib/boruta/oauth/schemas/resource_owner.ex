defmodule Boruta.Oauth.ResourceOwner do
  @moduledoc """
  Oauth resource owner schema
  """

  @enforce_keys [:sub]
  defstruct sub: nil,
            client_id: nil,
            code_verifier: nil,
            username: nil,
            last_login_at: nil,
            blocked: false,
            extra_claims: %{},
            authorization_details: [],
            presentation_configuration: %{},
            credential_configuration: %{}

  @type t :: %__MODULE__{
          sub: String.t(),
          client_id: String.t() | nil,
          code_verifier: String.t() | nil,
          username: String.t() | nil,
          last_login_at: DateTime.t() | nil,
          blocked: boolean(),
          extra_claims: Boruta.Oauth.IdToken.claims(),
          authorization_details: list(map()),
          presentation_configuration: %{
            String.t() => %{
              definition: map()
            }
          },
          credential_configuration: %{
            String.t() => %{
              version: String.t(),
              vct: String.t() | nil,
              defered: boolean(),
              types: list(String.t()),
              format: list(String.t()),
              time_to_live: integer(),
              claims:
                list(
                  String.t()
                  | %{
                      String.t() => String.t()
                    }
                )
            }
          }
        }

  def agent_sub, do: "from_agent_token"

  def ensure_valid(%__MODULE__{blocked: true}), do: {:error, "Resource owner is blocked"}
  def ensure_valid(_resource_owner), do: :ok
end
