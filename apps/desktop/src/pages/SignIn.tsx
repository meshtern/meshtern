import { Image, Scroll, signal, Text, View } from "nsh";
import { Button } from "nsh/base";
import { changeLanguage, t } from "../lib/language";
import type { Model } from "../lib/model";
import type { Choosing } from "../lib/service";
import { Action, Field, interactive, Title } from "../ui/Controls";
import { Icon } from "../ui/Icon";
import tern from "../ui/tern.svg";

export function SignIn(props: { model: Model }) {
  const model = props.model;
  const login = signal("");
  const password = signal("");
  const mfa = signal("");
  const code = signal("");
  const incomplete = () => model.sso() ? !code().trim() : !login().trim() || !password();

  function submit() {
    if (incomplete()) return;
    const token = mfa().trim() || undefined;
    const request = model.sso()
      ? model.send({ action: "finish_sso", code: code().trim(), mfa: token })
      : model.send({ action: "sign_in", login: login().trim(), password: password(), code: token });
    code.set("");
    password.set("");
    mfa.set("");
    return request;
  }

  return (
    <Scroll class="flex-1">
      <View class="items-center px-6 pt-4 pb-6">
        <View class="max-w-[360px] w-full gap-3">
          <View class="items-center pb-1 gap-1">
            <Image src={tern} class="size-12" />
            <Text class="font-semibold text-foreground text-2xl">
              {model.sso() ? t("completeSignIn") : t("signInToYourOrganization")}
            </Text>
          </View>
          <If when={!model.sso()}>
            <Field label={t("account")} value={login} />
            <Field label={t("password")} masked value={password} onSubmit={submit} />
          </If>
          <If when={model.sso()}>
            <Field label={t("oneTimeCodeFromYourBrowser")} masked value={code} onSubmit={submit} />
          </If>
          <Field label={t("authenticatorCodeIfEnabled")} value={mfa} onSubmit={submit} />
          <Action label={t("signIn")} variant="primary" disabled={incomplete()} busy={model.busy()} onPress={submit} />
          <If when={!model.sso()}>
            <Action label={t("useSingleSignOn")} disabled={model.busy()}
              onPress={() => model.send({ action: "start_sso" })} />
          </If>
          <If when={model.sso()}>
            <Action label={t("cancel")} disabled={model.busy()} onPress={() => {
              code.set("");
              mfa.set("");
              return model.send({ action: "sign_out" });
            }} />
          </If>
          <Action variant="quiet" label={t("languageShort")} onPress={changeLanguage} />
        </View>
      </View>
    </Scroll>
  );
}

export function ChooseNetwork(props: { model: Model; account: Choosing }) {
  const model = props.model;
  return (
    <Scroll class="flex-1">
      <View class="gap-4 p-6">
        <Title title={t("chooseANetwork")}>
          <Action variant="quiet" label={t("signOut")} onPress={() => model.send({ action: "sign_out" })} />
        </Title>
        <Text class="text-[15px] text-muted-foreground">{props.account.organization} / {props.account.login}</Text>
        <If when={!props.account.networks.length}>
          <Text class="text-foreground text-sm">{t("noAvailableNetworks")}</Text>
        </If>
        <Each of={props.account.networks} key={network => network.id}>
          {network => (
            <Button class={interactive + " p-3 border border-border hover:bg-accent"}
              disabled={model.busy()} onPress={() => model.send({ action: "join", network: network().id })}>
              <Icon name="globe" color="primary" size={21} />
              <Text class="text-base flex-1 font-medium text-foreground">{network().name}</Text>
              <Text class="text-primary text-sm">
                {model.pending() === network().id ? t("checkApproval") : t("join")}
              </Text>
              <Icon name="next" color="primary" />
            </Button>
          )}
        </Each>
        <If when={model.pending()}>
          <Text class="text-muted-foreground text-sm">{t("yourRequestIsWaitingForApproval")}</Text>
        </If>
      </View>
    </Scroll>
  );
}
