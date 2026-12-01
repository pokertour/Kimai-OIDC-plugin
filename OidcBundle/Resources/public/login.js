(() => {
    const script = document.currentScript;
    const password = document.querySelector('input[type="password"][name="_password"]');
    const form = password?.closest('form');
    if (!form || document.getElementById('kimai-oidc-login')) {
        return;
    }

    const wrapper = document.createElement('div');
    wrapper.className = 'mt-3';
    const link = document.createElement('a');
    link.id = 'kimai-oidc-login';
    link.className = 'btn w-100 btn-' + script.dataset.oidcVariant;
    link.href = script.dataset.oidcUrl;
    link.textContent = script.dataset.oidcLabel;
    wrapper.append(link);
    form.after(wrapper);
})();
