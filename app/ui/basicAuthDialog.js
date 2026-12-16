const html = require('choo/html');

module.exports = function(invalidCredentials = false) {
  return function(state, emit, close) {
    return html`
      <send-signup-dialog
        class="flex flex-col justify-center my-16 md:my-0 px-8 md:px-24 w-full h-full"
      >
        <section class="flex flex-col flex-shrink-0 self-center">
          <h1 class="text-3xl font-bold text-center">
            ${state.translate('uploadAuthTitle')}
          </h1>
          <p class="leading-normal text-center my-4">
            ${state.translate('uploadAuthDescription')}
          </p>
        </section>
        <section class="flex flex-col flex-grow m-4 md:self-center md:w-128">
          ${invalidCredentials
            ? html`
                <p class="mb-3 text-center" role="alert">
                  ${state.translate('uploadAuthInvalid')}
                </p>
              `
            : ''}
          <form onsubmit="${submit}" autocomplete="off" data-no-csrf>
            <label class="block mb-1" for="upload-auth-username">
              ${state.translate('uploadAuthUsername')}
            </label>
            <input
              id="upload-auth-username"
              name="username"
              type="text"
              class="border-default rounded-lg w-full px-2 py-1 h-12 mb-3 text-lg text-grey-70 leading-loose dark:bg-grey-80 dark:text-white"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              required
            />
            <label class="block mb-1" for="upload-auth-password">
              ${state.translate('uploadAuthPassword')}
            </label>
            <input
              id="upload-auth-password"
              name="password"
              type="password"
              class="border-default rounded-lg w-full px-2 py-1 h-12 mb-3 text-lg text-grey-70 leading-loose dark:bg-grey-80 dark:text-white"
              autocomplete="off"
              required
            />
            <input
              class="btn rounded-lg w-full flex flex-shrink-0 items-center justify-center"
              value="${state.translate('signInOnlyButton')}"
              title="${state.translate('signInOnlyButton')}"
              type="submit"
            />
          </form>
          <button
            class="my-3 link-primary font-medium"
            title="${state.translate('deletePopupCancel')}"
            onclick="${close}"
          >
            ${state.translate('deletePopupCancel')}
          </button>
        </section>
      </send-signup-dialog>
    `;

    function submit(event) {
      event.preventDefault();
      const form = event.currentTarget;
      emit('basicAuthSubmit', {
        username: form.elements.username.value,
        password: form.elements.password.value
      });
    }
  };
};
